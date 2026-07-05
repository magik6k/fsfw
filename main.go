// fsfw — filesystem firewall.
//
// Rootless, daemon-less sandbox for agentic tools: re-executes itself inside a
// fresh user+mount namespace, makes the entire mount tree read-only, and
// re-attaches writable clones of an allowlist of paths (cwd, XDG dirs,
// ~/.claude, /tmp, ...). Everything else (pid, net, ipc namespaces, env vars,
// the terminal) is shared with the host. Run it once per terminal; the
// namespace lives exactly as long as the shell/command it spawns.
//
// Stage 1 (no _FSFW_STAGE2 in env): fork/exec /proc/self/exe with
// CLONE_NEWUSER|CLONE_NEWNS and a single-line self uid/gid mapping, wait,
// propagate the exit status.
//
// Stage 2 (inside the namespace): detach rw clones of the allowlist via
// open_tree(OPEN_TREE_CLONE|AT_RECURSIVE), flip the whole tree read-only via
// mount_setattr(AT_RECURSIVE, MOUNT_ATTR_RDONLY), move_mount the clones back
// over their paths, then exec the user's command (default: $SHELL).
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const stage2Env = "_FSFW_STAGE2"

func usage() {
	fmt.Fprint(os.Stderr, `usage: fsfw [--agentic] [--rw PATH]... [--] [command [args...]]

Runs command (default: $SHELL) with the filesystem read-only except for a
profile-defined allowlist of writable paths.

profiles:
  --agentic   cwd, $XDG_CONFIG_HOME, $XDG_CACHE_HOME, ~/.local, ~/.claude,
              shell history files ($HISTFILE, ~/.histfile, ~/.*_history,
              ~/.histdb, ...), /tmp, /dev/shm  (and /proc stays writable)
              [default]

options:
  --rw PATH        allow writes to an additional path (repeatable)
  --bind DEST=SRC  mount SRC over DEST inside the sandbox, writable
                   (repeatable; DEST is created on the host if missing,
                   existing host content at DEST is hidden underneath)
`)
}

func main() {
	profile, extraRW, binds, argv, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "fsfw:", err)
		usage()
		os.Exit(2)
	}
	if os.Getenv(stage2Env) == "1" {
		if err := stage2(profile, extraRW, binds, argv); err != nil {
			fmt.Fprintln(os.Stderr, "fsfw:", err)
			os.Exit(1)
		}
		panic("unreachable") // stage2 execs on success
	}
	os.Exit(stage1())
}

func parseArgs(args []string) (profile string, extraRW, binds, argv []string, err error) {
	profile = "agentic"
	addBind := func(v string) error {
		d, s, ok := strings.Cut(v, "=")
		if !ok || d == "" || s == "" {
			return fmt.Errorf("--bind wants DEST=SRC, got %q", v)
		}
		binds = append(binds, v)
		return nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return profile, extraRW, binds, args[i+1:], nil
		case a == "--agentic":
			profile = "agentic"
		case a == "--rw":
			if i+1 >= len(args) {
				return "", nil, nil, nil, errors.New("--rw needs a path argument")
			}
			i++
			extraRW = append(extraRW, args[i])
		case strings.HasPrefix(a, "--rw="):
			extraRW = append(extraRW, strings.TrimPrefix(a, "--rw="))
		case a == "--bind":
			if i+1 >= len(args) {
				return "", nil, nil, nil, errors.New("--bind needs a DEST=SRC argument")
			}
			i++
			if err := addBind(args[i]); err != nil {
				return "", nil, nil, nil, err
			}
		case strings.HasPrefix(a, "--bind="):
			if err := addBind(strings.TrimPrefix(a, "--bind=")); err != nil {
				return "", nil, nil, nil, err
			}
		case a == "-h" || a == "--help":
			usage()
			os.Exit(0)
		case strings.HasPrefix(a, "-"):
			return "", nil, nil, nil, fmt.Errorf("unknown profile or flag %q", a)
		default:
			return profile, extraRW, binds, args[i:], nil
		}
	}
	return profile, extraRW, binds, nil, nil
}

// stage1 re-executes fsfw inside a new user+mount namespace and waits for it.
func stage1() int {
	uid, gid := os.Getuid(), os.Getgid()
	cmd := exec.Command("/proc/self/exe", os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), stage2Env+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		// Map our own uid/gid to itself: files keep their real owner and the
		// sandboxed process gains no privilege besides CAP_SYS_ADMIN over the
		// new (empty-of-consequence) namespaces. A single self-mapping is the
		// only one an unprivileged process may write.
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		GidMappingsEnableSetgroups: false,
		// We stay uid!=0 inside the namespace, so exec would strip the
		// namespace capabilities stage2 needs for mount surgery. Carry
		// CAP_SYS_ADMIN across the exec as an ambient capability; stage2
		// drops it again before running the user's command.
		AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN},
	}

	// The interactive shell inside owns the terminal; don't let ^C/^\ kill
	// the outer supervisor before the inner session ends.
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT)

	err := cmd.Run()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	fmt.Fprintln(os.Stderr, "fsfw: starting sandbox:", err)
	fmt.Fprintln(os.Stderr, "fsfw: (unprivileged user namespaces must be enabled: sysctl kernel.unprivileged_userns_clone)")
	return 1
}

// stage2 runs inside the namespace: does the mount surgery and execs the command.
func stage2(profile string, extraRW, binds, argv []string) error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}

	// Stop mount events from propagating back to the host namespace.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("making mount tree private: %w", err)
	}

	specs := profileRW(cwd, extraRW)
	for _, b := range binds {
		d, s, _ := strings.Cut(b, "=") // validated in parseArgs
		ad, err1 := filepath.Abs(d)
		as, err2 := filepath.Abs(s)
		if err1 != nil || err2 != nil {
			return fmt.Errorf("resolving --bind %s: %v", b, errors.Join(err1, err2))
		}
		specs = append(specs, pathSpec{dest: ad, src: as})
	}
	mounts, err := preparePaths(specs)
	if err != nil {
		return err
	}

	// Detach recursive rw clones of the sources before the read-only sweep.
	type rwClone struct {
		dest string
		fd   int
	}
	var clones []rwClone
	for _, m := range mounts {
		fd, err := unix.OpenTree(unix.AT_FDCWD, m.src, unix.OPEN_TREE_CLONE|unix.AT_RECURSIVE|unix.OPEN_TREE_CLOEXEC)
		if err != nil {
			return fmt.Errorf("cloning mount of %s: %w", m.src, err)
		}
		clones = append(clones, rwClone{m.dest, fd})
	}

	if err := makeAllReadonly(); err != nil {
		return err
	}

	// /proc is (usually) its own mount, so instead of clone+reattach we can
	// simply clear the RDONLY we just set — it is ours, not a locked flag.
	// Keeping /proc writable avoids breaking tools that poke /proc/self/*
	// (real protection of /proc is permission checks, not the mount flag).
	if err := unix.MountSetattr(unix.AT_FDCWD, "/proc", 0,
		&unix.MountAttr{Attr_clr: unix.MOUNT_ATTR_RDONLY}); err != nil {
		fmt.Fprintf(os.Stderr, "fsfw: warning: could not keep /proc writable: %v\n", err)
	}

	for _, c := range clones {
		if err := unix.MoveMount(c.fd, "", unix.AT_FDCWD, c.dest, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
			return fmt.Errorf("re-attaching writable %s: %w", c.dest, err)
		}
		unix.Close(c.fd)
	}

	// cwd now refers to the old (read-only) mount; step onto the fresh rw one.
	if err := os.Chdir(cwd); err != nil {
		return fmt.Errorf("re-entering %s: %w", cwd, err)
	}

	if len(argv) == 0 {
		sh := os.Getenv("SHELL")
		if sh == "" {
			sh = "/bin/sh"
		}
		argv = []string{sh}
	}
	exe, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}

	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, stage2Env+"=") {
			env = append(env, e)
		}
	}
	env = append(env, "FSFW_PROFILE="+profile)

	// Drop the ambient CAP_SYS_ADMIN that let us do the mount surgery;
	// without it the sandboxed process cannot flip the mounts back to rw
	// (and flags inherited into any nested namespace it creates are locked).
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fmt.Errorf("dropping ambient capabilities: %w", err)
	}

	var shown []string
	for _, m := range mounts {
		if m.src == m.dest {
			shown = append(shown, m.dest)
		} else {
			shown = append(shown, m.dest+"<="+m.src)
		}
	}
	fmt.Fprintf(os.Stderr, "fsfw: filesystem read-only except: %s\n", strings.Join(shown, " "))
	return unix.Exec(exe, argv, env)
}

type pathSpec struct {
	dest     string
	src      string // "" = same as dest (a plain rw self-bind)
	ensure   bool   // create as directory if missing (fs is still rw in stage2)
	optional bool   // silently skip if missing
}

// mountPair is a resolved, ready-to-mount (source, destination) pair.
type mountPair struct {
	src, dest string
}

// profileRW returns the writable-path allowlist for the (only) profile.
func profileRW(cwd string, extra []string) []pathSpec {
	home, _ := os.UserHomeDir()
	xdg := func(envVar, fallback string) string {
		if v := os.Getenv(envVar); v != "" {
			return v
		}
		if home == "" {
			return ""
		}
		return filepath.Join(home, fallback)
	}
	specs := []pathSpec{
		{dest: cwd},
		{dest: xdg("XDG_CONFIG_HOME", ".config"), ensure: true},
		{dest: xdg("XDG_CACHE_HOME", ".cache"), ensure: true},
		{dest: "/tmp"},
		{dest: "/dev/shm"},
	}
	if home != "" {
		specs = append(specs,
			pathSpec{dest: filepath.Join(home, ".local"), ensure: true}, // XDG data/state homes
			pathSpec{dest: filepath.Join(home, ".claude"), ensure: true},
		)
		// Shell histories live directly in $HOME, which stays read-only, so
		// bind each one individually. Files are bound in place; only ones
		// that already exist (creating them for every shell would litter
		// $HOME). zsh, bash, ksh, csh/tcsh, and zsh-histdb (a directory).
		for _, h := range []string{
			".histfile", ".zsh_history", ".zhistory",
			".bash_history", ".sh_history", ".history", ".histdb",
		} {
			specs = append(specs, pathSpec{dest: filepath.Join(home, h), optional: true})
		}
	}
	if hf := os.Getenv("HISTFILE"); hf != "" {
		specs = append(specs, pathSpec{dest: hf, optional: true})
	}
	for _, p := range extra {
		if abs, err := filepath.Abs(p); err == nil {
			specs = append(specs, pathSpec{dest: abs})
		}
	}
	return specs
}

// preparePaths creates missing mountpoints where allowed (the fs is still
// writable at this point), resolves symlinks, drops missing paths and
// duplicates, and orders parents before children so stacked attachments
// resolve correctly. Explicit --bind specs fail hard and win over profile
// entries targeting the same destination.
func preparePaths(specs []pathSpec) ([]mountPair, error) {
	byDest := make(map[string]int)
	var out []mountPair
	for _, s := range specs {
		if s.dest == "" {
			continue
		}
		explicit := s.src != ""
		src := s.src
		if src == "" {
			src = s.dest
		}
		if s.ensure {
			_ = os.MkdirAll(src, 0o755)
		}
		rsrc, err := filepath.EvalSymlinks(src)
		if err != nil {
			if explicit {
				return nil, fmt.Errorf("--bind source %s: %w", src, err)
			}
			if !s.optional {
				fmt.Fprintf(os.Stderr, "fsfw: skipping writable path %s: %v\n", src, err)
			}
			continue
		}
		dest := s.dest
		if explicit {
			// The mountpoint must exist; materialize it on the host
			// (persists after exit — the cost of binding onto a fresh path).
			if err := ensureMountpoint(dest, rsrc); err != nil {
				return nil, fmt.Errorf("--bind target %s: %w (create it once on the host?)", dest, err)
			}
		}
		rdest, err := filepath.EvalSymlinks(dest)
		if err != nil {
			if explicit {
				return nil, fmt.Errorf("--bind target %s: %w", dest, err)
			}
			if !s.optional {
				fmt.Fprintf(os.Stderr, "fsfw: skipping writable path %s: %v\n", dest, err)
			}
			continue
		}
		if i, dup := byDest[rdest]; dup {
			if explicit {
				out[i] = mountPair{rsrc, rdest}
			}
			continue
		}
		byDest[rdest] = len(out)
		out = append(out, mountPair{rsrc, rdest})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return strings.Count(out[i].dest, "/") < strings.Count(out[j].dest, "/")
	})
	return out, nil
}

// ensureMountpoint creates dest so src can be mounted onto it: a directory
// for directory sources, an empty file for file sources. No-op if dest exists.
func ensureMountpoint(dest, src string) error {
	if _, err := os.Lstat(dest); err == nil {
		return nil
	}
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return os.MkdirAll(dest, 0o755)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	return f.Close()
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
	// fall back to flagging each mount individually, best-effort.
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("reading mountinfo for read-only fallback: %w", err)
	}
	rootFailed := error(nil)
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		mp := unescapeMountPath(f[4])
		if err := unix.MountSetattr(unix.AT_FDCWD, mp, 0, attr); err != nil {
			if mp == "/" {
				rootFailed = err
			} else {
				fmt.Fprintf(os.Stderr, "fsfw: warning: could not make %s read-only: %v\n", mp, err)
			}
		}
	}
	if rootFailed != nil {
		return fmt.Errorf("making / read-only: %w", rootFailed)
	}
	return nil
}

// unescapeMountPath undoes the octal escaping used in /proc/self/mountinfo.
func unescapeMountPath(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}
