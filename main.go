// fsfw — filesystem firewall.
//
// Rootless sandbox for agentic tools. `fsfw` re-executes itself inside fresh
// namespaces (stage 2, sandbox.go), which builds the sandbox's filesystem and
// runs the command. The original process stays outside as the supervisor: it
// serves the gate filesystem (gate.go), holds the ssh keys (sshagent.go), and
// relays questions to the user (prompt.go). Nothing outlives the command.
//
// Profiles:
//
//	--agentic   system directories read-only; the working directory and a few
//	            tool directories writable; everything else hidden until the
//	            user approves it; ssh keys usable per host only.
//	--readonly  the whole host filesystem visible but read-only, except the
//	            same writable directories. No FUSE, no prompts.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	stage2Env = "_FSFW_STAGE2"
	planEnv   = "_FSFW_PLAN"
	ctlFD     = 3           // supervisor <-> stage 2 control socket in the child
	boxInside = "/run/fsfw" // where the session's sockets appear in the sandbox
)

func usage() {
	fmt.Fprint(os.Stderr, `usage: fsfw [--agentic|--readonly] [options] [--] [command [args...]]
       fsfw approve

Runs command (default: $SHELL) in a sandbox where only the current directory
and a few tool directories are writable.

profiles:
  --agentic   [default] Only system directories (/usr, /etc, ...) are visible,
              read-only. Writable: cwd, $XDG_CONFIG_HOME, $XDG_CACHE_HOME,
              ~/.local, ~/.claude, shell history. Readable: shell startup
              files, ~/.gitconfig, ~/.gitignore, ~/.Xauthority and the
              directories on $PATH. Anything else (the rest of
              $HOME, /data, /mnt, ...) is hidden; when the command reaches for
              it you are asked: once / for a day / always / no. Private /tmp,
              /run and process list. ssh private keys never enter the sandbox;
              each use is approved per destination host.
  --readonly  The whole filesystem stays visible, read-only except the paths
              above plus /tmp and /dev/shm. No prompts.

options:
  --rw PATH        allow writes to a path without asking (repeatable)
  --ro PATH        allow reading a path without asking (repeatable)
  --bind DEST=SRC  mount SRC over DEST, writable (repeatable)
  --no-popup       don't ask in this terminal (see below)

Questions pop up in the sandbox's own terminal, over whatever is running in
it; Ctrl-\ gives the popup the keyboard, then one key answers. Two other ways:
  fsfw approve     in another terminal: the questions of every sandbox
  FSFW_PROMPT_CMD  a menu command (choices on stdin, the pick on stdout),
                   e.g. FSFW_PROMPT_CMD='dmenu -l 12 -p "$FSFW_PROMPT"'

Standing answers live in ~/.config/fsfw/policy.json.
`)
}

type config struct {
	profile string
	rw, ro  []string
	binds   []string
	argv    []string
	noPopup bool
}

type mountSpec struct {
	Src  string
	Dest string
	RO   bool `json:",omitempty"`
}

// plan is everything stage 2 needs to build the sandbox.
type plan struct {
	Profile   string
	Gated     bool
	Cwd       string
	Mounts    []mountSpec // direct mounts of host paths
	Masks     []string    // directories to cover with an empty read-only tmpfs
	SSHDir    string      // ~/.ssh, to be shown without its private keys
	RunRO     []string    // host /run entries the sandbox still needs (DNS)
	Box       string      // host directory holding the session's sockets
	PolicyDir string      // where policy.json lives (host side only)
	Argv      []string
	Env       []string
	Banner    []string
}

func main() {
	// Stay on the main thread: the parent-death signal and the capability
	// handling below are per-thread.
	runtime.LockOSThread()
	if os.Getenv(stage2Env) == "1" {
		stage2Main()
	}
	if len(os.Args) > 1 && os.Args[1] == "approve" {
		os.Exit(approveMain())
	}
	cfg, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "fsfw:", err)
		usage()
		os.Exit(2)
	}
	os.Exit(supervise(cfg))
}

func parseArgs(args []string) (*config, error) {
	cfg := &config{profile: "agentic"}
	value := func(i *int, name string) (string, error) {
		if v, ok := strings.CutPrefix(args[*i], name+"="); ok {
			return v, nil
		}
		if *i+1 >= len(args) {
			return "", fmt.Errorf("%s needs an argument", name)
		}
		*i++
		return args[*i], nil
	}
	is := func(a, name string) bool { return a == name || strings.HasPrefix(a, name+"=") }
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			cfg.argv = args[i+1:]
			return cfg, nil
		case a == "--agentic":
			cfg.profile = "agentic"
		case a == "--readonly":
			cfg.profile = "readonly"
		case a == "--no-popup":
			cfg.noPopup = true
		case is(a, "--rw"), is(a, "--ro"):
			name := a[:4]
			v, err := value(&i, name)
			if err != nil {
				return nil, err
			}
			if name == "--rw" {
				cfg.rw = append(cfg.rw, v)
			} else {
				cfg.ro = append(cfg.ro, v)
			}
		case is(a, "--bind"):
			v, err := value(&i, "--bind")
			if err != nil {
				return nil, err
			}
			if d, s, ok := strings.Cut(v, "="); !ok || d == "" || s == "" {
				return nil, fmt.Errorf("--bind wants DEST=SRC, got %q", v)
			}
			cfg.binds = append(cfg.binds, v)
		case a == "-h" || a == "--help":
			usage()
			os.Exit(0)
		case strings.HasPrefix(a, "-"):
			return nil, fmt.Errorf("unknown profile or flag %q", a)
		default:
			cfg.argv = args[i:]
			return cfg, nil
		}
	}
	return cfg, nil
}

// planner collects the direct mounts and the built-in policy rules.
type planner struct {
	p      *plan
	rules  []rule
	byDest map[string]int
}

type entry struct {
	dest     string
	src      string // "" = dest itself
	ro       bool
	ensure   bool // create as a directory if missing
	optional bool // skip silently if missing
}

func (b *planner) allow(path string, lvl level) {
	b.rules = append(b.rules, rule{Path: path, Access: lvl.String()})
}

func (b *planner) add(e entry) error {
	explicit := e.src != ""
	src := e.src
	if src == "" {
		src = e.dest
	}
	if e.ensure {
		_ = os.MkdirAll(src, 0o755)
	}
	rsrc, err := filepath.EvalSymlinks(src)
	if err != nil {
		if explicit {
			return fmt.Errorf("--bind source %s: %w", src, err)
		}
		if !e.optional {
			fmt.Fprintf(os.Stderr, "fsfw: skipping %s: %v\n", src, err)
		}
		return nil
	}
	fi, err := os.Stat(rsrc)
	if err != nil {
		return err
	}
	if explicit && !b.p.Gated {
		// The mountpoint has to exist on the host; in the agentic profile
		// stage 2 creates it inside the sandbox's own root instead.
		if err := ensureMountpoint(e.dest, fi.IsDir()); err != nil {
			return fmt.Errorf("--bind target %s: %w (create it once on the host?)", e.dest, err)
		}
	}
	dest := resolveLoose(e.dest)

	lvl := lvlWrite
	if e.ro {
		lvl = lvlRead
	}
	b.allow(dest, lvl)
	if e.dest != dest {
		b.allow(filepath.Clean(e.dest), lvl) // a symlink leading there must be visible too
	}

	switch {
	case !b.p.Gated && e.ro:
		return nil // everything is already readable
	case b.p.Gated && !explicit && !fi.IsDir() && underGate(dest):
		// A single file is better served by the gate than by a file bind:
		// programs replace files by renaming over them, which a mount on
		// the file would refuse.
		return nil
	}
	m := mountSpec{Src: rsrc, Dest: dest, RO: e.ro}
	if i, dup := b.byDest[dest]; dup {
		if explicit {
			b.p.Mounts[i] = m
		}
		return nil
	}
	b.byDest[dest] = len(b.p.Mounts)
	b.p.Mounts = append(b.p.Mounts, m)
	return nil
}

// resolveLoose resolves symlinks in as much of path as exists.
func resolveLoose(path string) string {
	path = filepath.Clean(path)
	rest := ""
	for p := path; ; p = filepath.Dir(p) {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(r, rest)
		}
		if p == "/" {
			return path
		}
		rest = filepath.Join(filepath.Base(p), rest)
	}
}

func buildPlan(cfg *config) (*plan, []rule, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, nil, err
	}
	home, _ := os.UserHomeDir()
	p := &plan{Profile: cfg.profile, Gated: cfg.profile == "agentic", Cwd: cwd, Argv: cfg.argv}
	if len(p.Argv) == 0 {
		sh := os.Getenv("SHELL")
		if sh == "" {
			sh = "/bin/sh"
		}
		p.Argv = []string{sh}
	}
	b := &planner{p: p, byDest: make(map[string]int)}
	inHome := func(name string) string { return filepath.Join(home, name) }
	xdg := func(envVar, fallback string) string {
		if v := os.Getenv(envVar); v != "" {
			return v
		}
		return inHome(fallback)
	}
	config := xdg("XDG_CONFIG_HOME", ".config")

	entries := []entry{{dest: cwd}}
	if home != "" {
		entries = append(entries,
			entry{dest: config, ensure: true},
			entry{dest: xdg("XDG_CACHE_HOME", ".cache"), ensure: true},
			entry{dest: inHome(".local"), ensure: true}, // XDG data/state homes
			entry{dest: inHome(".claude"), ensure: true},
			entry{dest: inHome(".histdb"), optional: true}, // zsh-histdb (sqlite, wants a real directory)
		)
	}
	var histories []string
	if home != "" {
		for _, h := range []string{".histfile", ".zsh_history", ".zhistory", ".bash_history", ".ash_history", ".sh_history", ".history"} {
			histories = append(histories, inHome(h))
		}
	}
	if hf := os.Getenv("HISTFILE"); filepath.IsAbs(hf) {
		histories = append(histories, hf)
	}
	if p.Gated {
		// Through the gate these are plain policy rules, and a trailing glob
		// lets them cover the lock and temp files shells and tools create
		// next to the real one (.histfile.LOCK, .claude.json.tmp.123, ...).
		for _, h := range histories {
			b.allow(h+"*", lvlWrite)
		}
		if home != "" {
			b.allow(inHome(".claude.json")+"*", lvlWrite)
			b.allow(inHome(".zcompdump")+"*", lvlWrite)
			// The shell we are about to start has to be able to start.
			for _, rc := range []string{".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout",
				".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".inputrc"} {
				b.allow(inHome(rc), lvlRead)
			}
			// What nearly every session would otherwise ask for first:
			// git's global configuration, and the cookie that lets
			// programs use the X display.
			for _, f := range []string{".gitconfig", ".gitignore", ".Xauthority"} {
				b.allow(inHome(f), lvlRead)
			}
		}
		// So do the programs on $PATH: those directories are already what
		// you hand to everything you run.
		for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
			r, err := filepath.EvalSymlinks(dir)
			if err != nil || !filepath.IsAbs(dir) || !underGate(r) {
				continue
			}
			if r == home || strings.HasPrefix(home, r+"/") {
				continue // $HOME itself on $PATH is not an invitation to read all of it
			}
			b.allow(r, lvlRead)
			b.allow(filepath.Clean(dir), lvlRead)
		}
	} else {
		for _, h := range histories {
			entries = append(entries, entry{dest: h, optional: true})
		}
		entries = append(entries, entry{dest: "/tmp"}, entry{dest: "/dev/shm"})
	}
	abs := func(path string) (string, error) {
		if path == "~" || strings.HasPrefix(path, "~/") {
			path = filepath.Join(home, path[1:])
		}
		return filepath.Abs(path)
	}
	for _, list := range []struct {
		paths []string
		ro    bool
	}{{cfg.rw, false}, {cfg.ro, true}} {
		for _, path := range list.paths {
			a, err := abs(path)
			if err != nil {
				return nil, nil, err
			}
			entries = append(entries, entry{dest: a, ro: list.ro})
		}
	}
	for _, bind := range cfg.binds {
		d, s, _ := strings.Cut(bind, "=")
		ad, err1 := abs(d)
		as, err2 := abs(s)
		if err := errors.Join(err1, err2); err != nil {
			return nil, nil, err
		}
		entries = append(entries, entry{dest: ad, src: as})
	}
	for _, e := range entries {
		if err := b.add(e); err != nil {
			return nil, nil, err
		}
	}

	// The standing answers must not be editable from inside any sandbox.
	p.PolicyDir = resolveLoose(filepath.Join(config, "fsfw"))
	if err := os.MkdirAll(p.PolicyDir, 0o700); err == nil {
		p.Masks = append(p.Masks, p.PolicyDir)
	}

	if p.Gated {
		if sshDir := inHome(".ssh"); home != "" {
			if r, err := filepath.EvalSymlinks(sshDir); err == nil {
				if _, taken := b.byDest[r]; !taken {
					p.SSHDir = r
					b.allow(r, lvlRead)
					b.allow(sshDir, lvlRead)
				}
			}
		}
		// DNS: /etc/resolv.conf usually points into /run.
		runRO := map[string]bool{}
		if fi, err := os.Stat("/run/systemd/resolve"); err == nil && fi.IsDir() {
			runRO["/run/systemd/resolve"] = true
		}
		if r, err := filepath.EvalSymlinks("/etc/resolv.conf"); err == nil && strings.HasPrefix(r, "/run/") {
			runRO[filepath.Dir(r)] = true
		}
		for d := range runRO {
			if d != "/run" {
				p.RunRO = append(p.RunRO, d)
			}
		}
		p.Env = append(p.Env,
			"SSH_AUTH_SOCK="+boxInside+"/agent.sock",
			fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", os.Getuid()))
	}
	p.Env = append(p.Env, "FSFW_PROFILE="+cfg.profile)

	var writable []string
	for _, m := range p.Mounts {
		if !m.RO {
			writable = append(writable, tildify(m.Dest, home))
		}
	}
	if p.Gated {
		p.Banner = append(p.Banner, "writable: "+strings.Join(writable, " "))
	} else {
		p.Banner = append(p.Banner, "filesystem read-only except: "+strings.Join(writable, " "))
	}
	return p, b.rules, nil
}

// supervise starts stage 2 in its namespaces and, for the agentic profile,
// provides the services that have to live outside the sandbox.
func supervise(cfg *config) int {
	if os.Getenv("FSFW_DEBUG") == "" {
		log.SetOutput(io.Discard) // library chatter would land in the user's terminal
	}
	p, rules, err := buildPlan(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fsfw:", err)
		return 1
	}
	home, _ := os.UserHomeDir()
	uid, gid := os.Getuid(), os.Getgid()

	cmd := exec.Command("/proc/self/exe")
	cmd.Args = []string{"fsfw"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	attr := &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		// Map our own uid/gid to itself: files keep their real owner and the
		// command still runs as "us". A single self-mapping is the only one
		// an unprivileged process may write.
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		GidMappingsEnableSetgroups: false,
		// We stay uid!=0 inside the namespace, so exec would strip the
		// capabilities stage 2 needs for mounting. Carry CAP_SYS_ADMIN across
		// as an ambient capability; stage 2 drops it before the command runs.
		AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN},
	}
	cmd.SysProcAttr = attr

	var g *gate
	var tp *termProxy
	var ctl, ctlChild *os.File
	if p.Gated {
		attr.Cloneflags |= syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC
		// If the supervisor dies, so does the sandbox (it could not work
		// without the gate anyway).
		attr.Pdeathsig = syscall.SIGKILL

		sess := filepath.Join(runtimeDir(), strconv.Itoa(os.Getpid()))
		p.Box = filepath.Join(sess, "box")
		if err := os.MkdirAll(p.Box, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, "fsfw:", err)
			return 1
		}
		defer os.RemoveAll(sess)

		pol := newPolicy(filepath.Join(p.PolicyDir, "policy.json"), rules)
		br := newBroker(fmt.Sprintf("%s [fsfw %d]", tildify(p.Cwd, home), os.Getpid()))
		if err := br.listen(filepath.Join(sess, "ctl.sock")); err != nil {
			fmt.Fprintln(os.Stderr, "fsfw:", err)
			return 1
		}
		proxy := newSSHProxy(pol, br, home)
		if err := proxy.listen(filepath.Join(p.Box, "agent.sock")); err != nil {
			fmt.Fprintln(os.Stderr, "fsfw:", err)
			return 1
		}
		if keys := proxy.keyNames(); len(keys) > 0 || proxy.upstream != "" {
			line := "ssh keys stay outside; each destination host asks first"
			if len(keys) > 0 {
				line += " (" + strings.Join(keys, ", ") + ")"
			}
			p.Banner = append(p.Banner, line)
		}
		if len(proxy.locked) > 0 {
			p.Banner = append(p.Banner, "ssh: passphrase-protected keys not loaded (add them to an ssh-agent first): "+strings.Join(proxy.locked, ", "))
		}
		g = newGate(pol, br, home)

		// Put ourselves between the terminal and the command, so questions
		// can be shown right here, over whatever it is displaying.
		how := "answer with `fsfw approve` in another terminal"
		switch {
		case br.hook != "":
			how = "you will be asked through $FSFW_PROMPT_CMD"
		case !cfg.noPopup:
			if tp = newTermProxy(); tp != nil {
				br.popup = tp.ask
				how = "you will be asked right here"
				cmd.Stdin, cmd.Stdout = tp.slave, tp.slave
				if _, err := unix.IoctlGetTermios(int(os.Stderr.Fd()), unix.TCGETS); err == nil {
					cmd.Stderr = tp.slave
				}
				// The command's terminal is the pty now: new session, with
				// the pty as its controlling terminal.
				attr.Setsid, attr.Setctty, attr.Ctty = true, true, 0
			}
		}
		p.Banner = append(p.Banner, "everything else outside system directories asks first: "+how)

		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fsfw:", err)
			return 1
		}
		ctl, ctlChild = os.NewFile(uintptr(pair[0]), "ctl"), os.NewFile(uintptr(pair[1]), "ctl-child")
		cmd.ExtraFiles = []*os.File{ctlChild} // becomes fd 3 (ctlFD) in the child
	}

	planJSON, err := json.Marshal(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fsfw:", err)
		return 1
	}
	cmd.Env = append(os.Environ(), stage2Env+"=1", planEnv+"="+string(planJSON))

	// The command inside owns the terminal; ^C and ^\ are for it.
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT)

	if tp != nil {
		if err := tp.start(); err != nil {
			fmt.Fprintln(os.Stderr, "fsfw:", err)
			return 1
		}
		defer tp.stop() // whatever happens, hand the terminal back as we found it
	}
	if err := cmd.Start(); err != nil {
		if tp != nil {
			tp.stop()
		}
		fmt.Fprintln(os.Stderr, "fsfw: starting sandbox:", err)
		fmt.Fprintln(os.Stderr, "fsfw: (unprivileged user namespaces must be enabled: sysctl kernel.unprivileged_userns_clone)")
		return 1
	}
	if p.Gated {
		ctlChild.Close()
		if tp != nil {
			tp.slave.Close() // only the sandbox holds it now: its exit closes the pty
		}
		go serveGate(g, ctl, cmd.Process.Pid)
	}

	err = cmd.Wait()
	if tp != nil {
		tp.finish()
	}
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
	fmt.Fprintln(os.Stderr, "fsfw:", err)
	return 1
}

// serveGate is the supervisor's side of the stage 2 handshake: receive the
// mounted FUSE device, serve it, and start enforcing policy the moment stage
// 2 says the sandbox is built.
func serveGate(g *gate, ctl *os.File, childPid int) {
	defer ctl.Close()
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := unix.Recvmsg(int(ctl.Fd()), buf, oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil || n == 0 {
		return // stage 2 failed before mounting; it reports why
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) == 0 {
		return
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) == 0 {
		return
	}
	g.pidNS, _ = os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", childPid))
	if err := g.serve(fds[0]); err != nil {
		fmt.Fprintf(os.Stderr, "fsfw: gate: %v\r\n", err)
		return
	}
	if _, err := ctl.Write([]byte{'K'}); err != nil {
		return
	}
	if _, err := ctl.Read(buf); err != nil || buf[0] != 'D' {
		return
	}
	g.setup.Store(false)
	_, _ = ctl.Write([]byte{'K'})
}
