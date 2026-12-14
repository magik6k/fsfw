package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Stage 2 runs inside the new namespaces with CAP_SYS_ADMIN over them, builds
// the sandbox's view of the filesystem, drops every privilege, and runs the
// user's command.

// Top-level directories shown read-only as they are; every other top-level
// directory is "not system" and goes through the gate.
var systemDirs = map[string]bool{
	"usr": true, "etc": true, "opt": true, "var": true, "bin": true, "sbin": true,
	"lib": true, "lib64": true, "lib32": true, "libx32": true, "nix": true, "snap": true, "gnu": true,
}

// Top-level directories the sandbox gets its own instance of.
var specialDirs = map[string]bool{"proc": true, "sys": true, "dev": true, "tmp": true, "run": true}

// underGate reports whether an absolute path is in gate territory.
func underGate(path string) bool {
	top, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	return top != "" && !systemDirs[top] && !specialDirs[top]
}

const sshConfigD = "/etc/ssh/ssh_config.d"

func stage2Main() {
	// We were started as /proc/self/exe; show up as "fsfw" in ps, not "exe".
	name := []byte("fsfw\x00")
	_ = unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&name[0])), 0, 0, 0)

	var p plan
	err := json.Unmarshal([]byte(os.Getenv(planEnv)), &p)
	if err == nil {
		if p.Gated {
			err = runGated(&p)
		} else {
			err = runReadonly(&p)
		}
	}
	fmt.Fprintln(os.Stderr, "fsfw:", err)
	os.Exit(1)
}

const cloneFlags = unix.OPEN_TREE_CLONE | unix.AT_RECURSIVE | unix.OPEN_TREE_CLOEXEC

// cloneTree detaches a private copy of the mount tree at src.
func cloneTree(src string, ro bool) (int, error) {
	fd, err := unix.OpenTree(unix.AT_FDCWD, src, cloneFlags)
	if err != nil {
		return -1, fmt.Errorf("cloning mount of %s: %w", src, err)
	}
	if ro {
		attr := &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}
		if err := unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, attr); err != nil {
			unix.Close(fd)
			return -1, fmt.Errorf("making clone of %s read-only: %w", src, err)
		}
	}
	return fd, nil
}

func attach(fd int, target string) error {
	err := unix.MoveMount(fd, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH)
	unix.Close(fd)
	if err != nil {
		return fmt.Errorf("mounting on %s: %w", target, err)
	}
	return nil
}

func tmpfs(target, opts string, flags uintptr) error {
	if err := unix.Mount("tmpfs", target, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|flags, opts); err != nil {
		return fmt.Errorf("mounting tmpfs on %s: %w", target, err)
	}
	return nil
}

// ensureMountpoint creates target so something can be mounted on it.
func ensureMountpoint(target string, dir bool) error {
	if _, err := os.Lstat(target); err == nil {
		return nil
	}
	if dir {
		return os.MkdirAll(target, 0o755)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	return f.Close()
}

// memFile is one entry of an in-memory copy of a small directory tree.
type memFile struct {
	rel  string
	dir  bool
	data []byte
}

// snapshot reads a directory tree into memory, following symlinks (the copy
// has plain files) and skipping anything that isn't a small regular file.
func snapshot(src string, maxDepth int, keep func(data []byte) bool) []memFile {
	var out []memFile
	var walk func(dir, rel string, depth int)
	walk = func(dir, rel string, depth int) {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			full, r := filepath.Join(dir, e.Name()), filepath.Join(rel, e.Name())
			fi, err := os.Stat(full)
			if err != nil {
				continue
			}
			switch {
			case fi.IsDir():
				out = append(out, memFile{rel: r, dir: true})
				if depth < maxDepth {
					walk(full, r, depth+1)
				}
			case fi.Mode().IsRegular() && fi.Size() <= 1<<20:
				if data, err := os.ReadFile(full); err == nil && keep(data) {
					out = append(out, memFile{rel: r, data: data})
				}
			}
		}
	}
	walk(src, "", 1)
	return out
}

// shadow returns an action that covers a directory with a tmpfs holding
// files. The copies belong to us, which is the point: programs like ssh refuse
// config files owned by anyone but root or the user, and inside the user
// namespace root's files appear to belong to "nobody".
func shadow(files []memFile, opts string, fileMode, dirMode os.FileMode) func(string) error {
	return func(target string) error {
		if err := tmpfs(target, opts, 0); err != nil {
			return err
		}
		for _, f := range files {
			path := filepath.Join(target, f.rel)
			if f.dir {
				if err := os.MkdirAll(path, dirMode); err != nil {
					return err
				}
			} else if err := os.WriteFile(path, f.data, fileMode); err != nil {
				return err
			}
		}
		return nil
	}
}

// action is one thing to mount at dest once the base filesystem is in place.
type action struct {
	dest string
	run  func(target string) error
}

// buildActions takes everything the plan needs from the host's view (mount
// clones, file contents) and returns the mounts to perform, parents first.
func buildActions(p *plan) ([]action, error) {
	var acts []action
	for _, m := range p.Mounts {
		fi, err := os.Stat(m.Src)
		if err != nil {
			return nil, err
		}
		fd, err := cloneTree(m.Src, m.RO)
		if err != nil {
			return nil, err
		}
		isDir := fi.IsDir()
		acts = append(acts, action{m.Dest, func(target string) error {
			if err := ensureMountpoint(target, isDir); err != nil {
				return fmt.Errorf("creating mountpoint %s: %w", target, err)
			}
			return attach(fd, target)
		}})
	}
	for _, m := range p.Masks {
		acts = append(acts, action{m, func(target string) error {
			if _, err := os.Stat(target); err != nil {
				return nil
			}
			return tmpfs(target, "mode=555", unix.MS_RDONLY)
		}})
	}
	if p.SSHDir != "" {
		files := snapshot(p.SSHDir, 3, func(data []byte) bool { return !isPrivateKey(data) })
		acts = append(acts, action{p.SSHDir, shadow(files, "mode=700", 0o600, 0o700)})
	}
	if fi, err := os.Stat(sshConfigD); err == nil && fi.IsDir() {
		files := snapshot(sshConfigD, 1, func([]byte) bool { return true })
		acts = append(acts, action{sshConfigD, shadow(files, "mode=755", 0o644, 0o755)})
	}
	sort.SliceStable(acts, func(i, j int) bool { return depth(acts[i].dest) < depth(acts[j].dest) })
	return acts, nil
}

// ---- --readonly: the host filesystem as it is, but read-only ----

func runReadonly(p *plan) error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("making mount tree private: %w", err)
	}
	acts, err := buildActions(p)
	if err != nil {
		return err
	}
	if err := makeAllReadonly(); err != nil {
		return err
	}
	// /proc is its own mount, so just clear the flag we set: real protection
	// of /proc is permission checks, and tools expect /proc/self/* writable.
	if err := unix.MountSetattr(unix.AT_FDCWD, "/proc", 0,
		&unix.MountAttr{Attr_clr: unix.MOUNT_ATTR_RDONLY}); err != nil {
		fmt.Fprintf(os.Stderr, "fsfw: warning: could not keep /proc writable: %v\n", err)
	}
	for _, a := range acts {
		if err := a.run(a.dest); err != nil {
			return err
		}
	}
	if err := os.Chdir(p.Cwd); err != nil {
		return err
	}
	exe, err := exec.LookPath(p.Argv[0])
	if err != nil {
		return err
	}
	// Without the ambient capability the command cannot undo any of this.
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fmt.Errorf("dropping ambient capabilities: %w", err)
	}
	printBanner(p)
	return unix.Exec(exe, p.Argv, sandboxEnv(p))
}

// makeAllReadonly sets the per-mount read-only flag on every mount in the
// namespace. Per-mount RDONLY doesn't touch the superblock, so the host is
// unaffected, and adding a restriction is permitted even on locked mounts.
func makeAllReadonly() error {
	attr := &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}
	if err := unix.MountSetattr(unix.AT_FDCWD, "/", unix.AT_RECURSIVE, attr); err == nil {
		return nil
	}
	// The recursive sweep is all-or-nothing; if some exotic mount refused,
	// flag each mount individually, best-effort.
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("reading mountinfo for read-only fallback: %w", err)
	}
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		mp := unescape.Replace(f[4])
		if err := unix.MountSetattr(unix.AT_FDCWD, mp, 0, attr); err != nil {
			if mp == "/" {
				return fmt.Errorf("making / read-only: %w", err)
			}
			fmt.Fprintf(os.Stderr, "fsfw: warning: could not make %s read-only: %v\n", mp, err)
		}
	}
	return nil
}

// ---- --agentic: a fresh root holding only system directories, with
// everything else behind the gate ----

func runGated(p *plan) error {
	ctl := os.NewFile(ctlFD, "ctl")
	uid, gid := os.Getuid(), os.Getgid()

	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("making mount tree private: %w", err)
	}

	// Phase 1: take what we need while the host filesystem is still the root.
	acts, err := buildActions(p)
	if err != nil {
		return err
	}
	type held struct {
		dest string
		fd   int
	}
	var system, runBinds []held
	var links [][2]string
	var gateTops []string
	ents, err := os.ReadDir("/")
	if err != nil {
		return err
	}
	for _, e := range ents {
		name := e.Name()
		fi, err := os.Lstat("/" + name)
		if err != nil {
			continue
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			if t, err := os.Readlink("/" + name); err == nil {
				links = append(links, [2]string{name, t})
			}
		case !fi.IsDir(), specialDirs[name]:
		case systemDirs[name]:
			fd, err := cloneTree("/"+name, true)
			if err != nil {
				return err
			}
			system = append(system, held{"/" + name, fd})
		default:
			gateTops = append(gateTops, name)
		}
	}
	for _, d := range []string{"/dev", "/sys"} {
		fd, err := cloneTree(d, true)
		if err != nil {
			return err
		}
		system = append(system, held{d, fd})
	}
	for _, d := range append([]string{p.Box}, p.RunRO...) {
		fd, err := cloneTree(d, true)
		if err != nil {
			return err
		}
		dest := d
		if d == p.Box {
			dest = boxInside
		}
		runBinds = append(runBinds, held{dest, fd})
	}

	// Phase 2: the new root, built on a tmpfs. Where it is mounted meanwhile
	// doesn't matter; pivot_root makes it "/".
	const root = "/tmp"
	if err := tmpfs(root, "mode=755", 0); err != nil {
		return err
	}
	for _, l := range links {
		if err := os.Symlink(l[1], root+"/"+l[0]); err != nil {
			return err
		}
	}
	mkdir := func(rel string, mode os.FileMode) error {
		if err := os.Mkdir(root+rel, mode); err != nil && !os.IsExist(err) {
			return err
		}
		return os.Chmod(root+rel, mode)
	}
	for _, s := range system {
		if err := mkdir(s.dest, 0o755); err != nil {
			return err
		}
		if err := attach(s.fd, root+s.dest); err != nil {
			return err
		}
	}
	// A fresh /proc for our own pid namespace: host processes, and the paths
	// into the host filesystem they would offer, are not in it.
	if err := mkdir("/proc", 0o555); err != nil {
		return err
	}
	if err := unix.Mount("proc", root+"/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mounting /proc: %w", err)
	}
	for _, t := range []string{"/tmp", "/run"} {
		if err := mkdir(t, 0o755); err != nil {
			return err
		}
	}
	scratch := map[string]string{"/tmp": "mode=1777", "/run": "mode=755", "/dev/shm": "mode=1777", "/var/tmp": "mode=1777"}
	for _, t := range []string{"/tmp", "/run", "/dev/shm", "/var/tmp"} {
		if fi, err := os.Stat(root + t); err != nil || !fi.IsDir() {
			continue
		}
		if err := tmpfs(root+t, scratch[t], 0); err != nil {
			return err
		}
	}
	if err := mkdir("/run/user", 0o755); err != nil {
		return err
	}
	if err := mkdir(fmt.Sprintf("/run/user/%d", uid), 0o700); err != nil {
		return err
	}
	for _, b := range runBinds {
		if err := os.MkdirAll(root+b.dest, 0o755); err != nil {
			return err
		}
		if err := attach(b.fd, root+b.dest); err != nil {
			return err
		}
	}

	// Phase 3: the gate. We mount the FUSE filesystem (only a process in this
	// user namespace can) and hand its device fd to the supervisor, which
	// serves it from outside. Each non-system top-level directory is then a
	// bind of the matching directory inside the gate.
	if len(gateTops) > 0 {
		staging := root + "/.fsfw-gate"
		if err := mkdir("/.fsfw-gate", 0o700); err != nil {
			return err
		}
		fuseFd, err := unix.Open("/dev/fuse", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("opening /dev/fuse: %w (the --readonly profile works without FUSE)", err)
		}
		opts := fmt.Sprintf("fd=%d,rootmode=40000,user_id=%d,group_id=%d,default_permissions", fuseFd, uid, gid)
		var flags uintptr = unix.MS_NOSUID | unix.MS_NODEV
		if err := unix.Mount("fsfw", staging, "fuse.fsfw", flags, opts+",allow_other"); err != nil {
			if err := unix.Mount("fsfw", staging, "fuse.fsfw", flags, opts); err != nil {
				return fmt.Errorf("mounting the gate filesystem: %w", err)
			}
		}
		if err := unix.Sendmsg(int(ctl.Fd()), []byte{'F'}, unix.UnixRights(fuseFd), nil, 0); err != nil {
			return fmt.Errorf("handing the gate to the supervisor: %w", err)
		}
		unix.Close(fuseFd)
		if err := expect(ctl, 'K'); err != nil {
			return fmt.Errorf("gate did not start: %w", err)
		}
		for _, top := range gateTops {
			if err := mkdir("/"+top, 0o755); err != nil {
				return err
			}
			if err := unix.Mount(staging+"/"+top, root+"/"+top, "", unix.MS_BIND, ""); err != nil {
				return fmt.Errorf("gating /%s: %w", top, err)
			}
		}
		if err := unix.Unmount(staging, unix.MNT_DETACH); err != nil {
			return err
		}
		_ = os.Remove(staging)
	}

	// Phase 4: direct mounts for what the profile allows outright. These
	// bypass the gate entirely (full speed, sockets work).
	for _, a := range acts {
		if err := a.run(root + a.dest); err != nil {
			return err
		}
	}
	if err := unix.MountSetattr(unix.AT_FDCWD, root, 0, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}); err != nil {
		return fmt.Errorf("sealing the root: %w", err)
	}

	// Phase 5: switch roots and let go of the host's.
	oldFd, err := unix.Open("/", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	newFd, err := unix.Open(root, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if err := unix.Fchdir(newFd); err != nil {
		return err
	}
	if err := unix.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Fchdir(oldFd); err != nil {
		return err
	}
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detaching the host root: %w", err)
	}
	unix.Close(oldFd)
	unix.Close(newFd)
	if err := os.Chdir("/"); err != nil {
		return err
	}

	// From here on the gate must enforce policy: wait until it says it does.
	if _, err := ctl.Write([]byte{'D'}); err != nil {
		return err
	}
	if err := expect(ctl, 'K'); err != nil {
		return fmt.Errorf("gate did not arm: %w", err)
	}
	ctl.Close()

	if err := os.Chdir(p.Cwd); err != nil {
		return err
	}
	return runInit(p)
}

func expect(f *os.File, want byte) error {
	b := make([]byte, 1)
	if _, err := f.Read(b); err != nil {
		return err
	}
	if b[0] != want {
		return fmt.Errorf("unexpected reply %q", b[0])
	}
	return nil
}

// runInit is PID 1 of the sandbox: it starts the command, reaps orphans, and
// exits with the command's status — at which point the kernel kills whatever
// the command left running.
func runInit(p *plan) error {
	// The terminal's signals are for the command, not for init.
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU)

	if err := dropPrivileges(); err != nil {
		return err
	}
	printBanner(p)
	exe, err := exec.LookPath(p.Argv[0])
	if err != nil {
		return err
	}

	cmd := &exec.Cmd{Path: exe, Args: p.Argv, Env: sandboxEnv(p),
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	if err := cmd.Start(); err != nil {
		return err
	}
	main := cmd.Process.Pid

	fwd := make(chan os.Signal, 8)
	signal.Notify(fwd, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2)
	go func() {
		for s := range fwd {
			_ = unix.Kill(main, s.(syscall.Signal))
		}
	}()

	for {
		var ws unix.WaitStatus
		pid, err := unix.Wait4(-1, &ws, 0, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			os.Exit(1)
		}
		if pid == main && (ws.Exited() || ws.Signaled()) {
			if ws.Signaled() {
				os.Exit(128 + int(ws.Signal()))
			}
			os.Exit(ws.ExitStatus())
		}
	}
}

// dropPrivileges gives up the namespace capabilities on every thread, so
// neither init nor anything it starts can touch the mounts again.
func dropPrivileges() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	_, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0)
	runtime.KeepAlive(&hdr)
	runtime.KeepAlive(&data)
	if errno != 0 {
		// cgo builds can't reach all threads; cover the one that will fork
		// (main is locked to it) and rely on being undumpable below.
		if err := unix.Capset(&hdr, &data[0]); err != nil {
			return fmt.Errorf("dropping capabilities: %w", err)
		}
		if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
			return fmt.Errorf("dropping ambient capabilities: %w", err)
		}
	}
	// Nothing in the sandbox may ptrace or read the memory of init.
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

func printBanner(p *plan) {
	for _, l := range p.Banner {
		fmt.Fprintln(os.Stderr, "fsfw:", l)
	}
}

// sandboxEnv is the caller's environment plus the plan's additions.
func sandboxEnv(p *plan) []string {
	set := make(map[string]bool)
	for _, e := range p.Env {
		k, _, _ := strings.Cut(e, "=")
		set[k] = true
	}
	set[stage2Env], set[planEnv] = true, true
	var env []string
	for _, e := range os.Environ() {
		if k, _, _ := strings.Cut(e, "="); !set[k] {
			env = append(env, e)
		}
	}
	return append(env, p.Env...)
}
