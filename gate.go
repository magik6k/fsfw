package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

const (
	onceTTL     = time.Minute      // how long "allow once" keeps a path open
	denyTTL     = 30 * time.Second // how long a plain "no" is remembered
	unansweredT = 10 * time.Second // back-off after a question nobody answered
	maxScopes   = 4
)

// gate is a passthrough filesystem over the host's "/" that asks before
// letting the sandbox see or change anything the policy doesn't cover. It is
// served by the supervisor, outside the sandbox, and bound into the sandbox
// for every non-system top-level directory.
type gate struct {
	pol   *policy
	br    *broker
	home  string
	setup atomic.Bool // sandbox is still being built: only fsfw itself is in there
	pidNS string      // the sandbox's pid namespace, to name callers

	mu       sync.Mutex
	inflight map[string]*gateCall
}

type gateCall struct {
	done  chan struct{}
	errno syscall.Errno
}

func newGate(pol *policy, br *broker, home string) *gate {
	g := &gate{pol: pol, br: br, home: home, inflight: make(map[string]*gateCall)}
	g.setup.Store(true)
	return g
}

// serve starts answering requests on an already-mounted /dev/fuse fd.
func (g *gate) serve(fuseFd int) error {
	var st syscall.Stat_t
	if err := syscall.Stat("/", &st); err != nil {
		return err
	}
	rd := &fs.LoopbackRoot{Path: "/", Dev: uint64(st.Dev)}
	rd.NewNode = func(rd *fs.LoopbackRoot, _ *fs.Inode, _ string, _ *syscall.Stat_t) fs.InodeEmbedder {
		return &gateNode{LoopbackNode: fs.LoopbackNode{RootData: rd}, g: g}
	}
	root := rd.NewNode(rd, nil, "", &st)
	rd.RootNode = root

	// Short cache lifetimes so revoked or expired grants stop working promptly;
	// no negative caching so files created on the host show up.
	ttl, none := time.Second, time.Duration(0)
	opts := &fs.Options{EntryTimeout: &ttl, AttrTimeout: &ttl, NegativeTimeout: &none}
	opts.MountOptions = fuse.MountOptions{EnableLocks: true, Logger: log.New(io.Discard, "", 0)}
	srv, err := fuse.NewServer(fs.NewNodeFS(root, opts), fmt.Sprintf("/dev/fd/%d", fuseFd), &opts.MountOptions)
	if err != nil {
		return err
	}
	go srv.Serve()
	return nil
}

func (g *gate) visible(path string) bool {
	return g.setup.Load() || g.pol.level(path) >= lvlEnter
}

// check decides whether the caller may use path at the wanted level, asking
// the user when the policy has no answer. With probe set (name lookups), a
// path that doesn't exist is reported as such without bothering anyone.
func (g *gate) check(ctx context.Context, path string, want level, probe bool) syscall.Errno {
	if g.setup.Load() {
		return 0
	}
	have := g.pol.level(path)
	if have == lvlDeny {
		return syscall.EACCES
	}
	if have >= want {
		return 0
	}
	if probe {
		if _, err := os.Lstat(path); err != nil {
			return fs.ToErrno(err)
		}
	}
	if want < lvlRead {
		want = lvlRead
	}

	// One question per (path, level) no matter how many syscalls are waiting.
	// The question outlives any single caller, so an interrupted syscall
	// doesn't cancel it for the others.
	key := want.String() + "\x00" + path
	g.mu.Lock()
	c := g.inflight[key]
	if c == nil {
		c = &gateCall{done: make(chan struct{})}
		g.inflight[key] = c
		who := g.callerName(ctx)
		go func() {
			c.errno = g.prompt(path, want, who)
			g.mu.Lock()
			delete(g.inflight, key)
			g.mu.Unlock()
			close(c.done)
		}()
	}
	g.mu.Unlock()

	select {
	case <-c.done:
		return c.errno
	case <-ctx.Done():
		return syscall.EINTR
	}
}

func (g *gate) show(path string, isDir bool) string {
	s := tildify(path, g.home)
	if isDir && !strings.HasSuffix(s, "/") {
		s += "/"
	}
	return s
}

func (g *gate) prompt(path string, want level, who string) syscall.Errno {
	fi, err := os.Lstat(path)
	isDir := err == nil && fi.IsDir()
	verb := "READ"
	if want == lvlWrite {
		verb = "WRITE"
	}

	// Besides the path itself, offer its parent directories, so one answer
	// can cover e.g. a whole toolchain or module cache. Never the home
	// directory or anything above it: that is what --ro/--rw are for.
	scopes := []string{path}
	for p := filepath.Dir(path); len(scopes) < maxScopes; p = filepath.Dir(p) {
		if p == "/" || p == g.home || strings.HasPrefix(g.home, p+"/") {
			break
		}
		scopes = append(scopes, p)
	}

	what := g.show(path, isDir)
	if isDir {
		what += " (whole directory)"
	}
	title := fmt.Sprintf("%s wants to %s %s", who, verb, what)

	opts := []option{{"n", "deny"}}
	var lines []string
	for i, s := range scopes {
		suffix, name := "", g.show(s, i > 0 || isDir)
		if i > 0 {
			suffix = strconv.Itoa(i + 1)
		}
		if len(scopes) > 1 {
			lines = append(lines, fmt.Sprintf("scope %d: %s", i+1, name))
		}
		opts = append(opts,
			option{"o" + suffix, fmt.Sprintf("allow once: %s %s", strings.ToLower(verb), name)},
			option{"d" + suffix, fmt.Sprintf("allow for a day: %s %s", strings.ToLower(verb), name)},
			option{"a" + suffix, fmt.Sprintf("always allow: %s %s", strings.ToLower(verb), name)})
	}
	hint := "[o]nce [d]ay [a]lways"
	if len(scopes) > 1 {
		hint += " (+scope, e.g. a2)"
	}
	if isDir && want == lvlRead {
		opts = append(opts, option{"e", "enter only: ask again for each entry inside " + what})
		hint += " [e]nter-only"
	}
	opts = append(opts, option{"N", "never allow " + g.show(path, isDir)})
	hint += " [n]o [N]ever"

	key := g.br.ask(context.Background(), title, lines, hint, opts)
	now := time.Now()
	until := func(d time.Duration) *time.Time { t := now.Add(d); return &t }
	switch key {
	case "":
		_ = g.pol.grant(path, lvlDeny, until(unansweredT), false)
		return syscall.EACCES
	case "n":
		_ = g.pol.grant(path, lvlDeny, until(denyTTL), false)
		return syscall.EACCES
	case "N":
		_ = g.pol.grant(path, lvlDeny, nil, true)
		return syscall.EACCES
	case "e":
		_ = g.pol.grant(path, lvlEnter, nil, false)
		return 0
	}
	scope := path
	if len(key) > 1 {
		if i, err := strconv.Atoi(key[1:]); err == nil && i >= 1 && i <= len(scopes) {
			scope = scopes[i-1]
		}
	}
	switch key[0] {
	case 'o':
		err = g.pol.grant(scope, want, until(onceTTL), false)
	case 'd':
		err = g.pol.grant(scope, want, until(24*time.Hour), true)
	case 'a':
		err = g.pol.grant(scope, want, nil, true)
	}
	if err != nil {
		// Could not persist: still honour the answer for this session.
		_ = g.pol.grant(scope, want, nil, false)
	}
	return 0
}

// callerName describes the sandboxed process behind a request. FUSE reports
// its pid as numbered inside the sandbox, so find the matching host process.
func (g *gate) callerName(ctx context.Context) string {
	c, ok := fuse.FromContext(ctx)
	if !ok || c.Pid == 0 {
		return "a process"
	}
	want := strconv.Itoa(int(c.Pid))
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		if e.Name()[0] < '0' || e.Name()[0] > '9' {
			continue
		}
		base := "/proc/" + e.Name()
		if ns, err := os.Readlink(base + "/ns/pid"); err != nil || ns != g.pidNS {
			continue
		}
		data, err := os.ReadFile(base + "/status")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) > 1 && f[0] == "NSpid:" && f[len(f)-1] == want {
				return fmt.Sprintf("%s (pid %d)", procCmdline(base), c.Pid)
			}
		}
	}
	return fmt.Sprintf("pid %d", c.Pid)
}

func procCmdline(base string) string {
	data, _ := os.ReadFile(base + "/cmdline")
	s := strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
	if s == "" {
		comm, _ := os.ReadFile(base + "/comm")
		s = strings.TrimSpace(string(comm))
	}
	if len(s) > 70 {
		s = s[:67] + "..."
	}
	return "`" + s + "`"
}

func tildify(path, home string) string {
	if home != "" && (path == home || strings.HasPrefix(path, home+"/")) {
		return "~" + path[len(home):]
	}
	return path
}

// gateNode is a loopback node with a policy check in front of every operation
// that reveals or changes something.
type gateNode struct {
	fs.LoopbackNode
	g *gate
}

func (n *gateNode) hostPath() string {
	return filepath.Join(n.RootData.Path, n.Path(n.Root()))
}

func (n *gateNode) child(name string) string {
	return filepath.Join(n.hostPath(), name)
}

func (n *gateNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	if errno := n.g.check(ctx, n.child(name), lvlEnter, true); errno != 0 {
		return nil, errno
	}
	return n.LoopbackNode.Lookup(ctx, name, out)
}

func (n *gateNode) OpendirHandle(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	dir := n.hostPath()
	if errno := n.g.check(ctx, dir, lvlEnter, false); errno != 0 {
		return nil, 0, errno
	}
	fh, fl, errno := n.LoopbackNode.OpendirHandle(ctx, flags)
	if errno != 0 {
		return nil, 0, errno
	}
	return &gateDir{inner: fh, g: n.g, dir: dir}, fl, 0
}

func (n *gateNode) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	return nil, syscall.ENOTSUP // listings go through OpendirHandle
}

func (n *gateNode) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	want := lvlRead
	if flags&syscall.O_ACCMODE != syscall.O_RDONLY || flags&syscall.O_TRUNC != 0 {
		want = lvlWrite
	}
	if errno := n.g.check(ctx, n.hostPath(), want, false); errno != 0 {
		return nil, 0, errno
	}
	return n.LoopbackNode.Open(ctx, flags)
}

func (n *gateNode) Create(ctx context.Context, name string, flags uint32, mode uint32, out *fuse.EntryOut) (*fs.Inode, fs.FileHandle, uint32, syscall.Errno) {
	if errno := n.g.check(ctx, n.child(name), lvlWrite, false); errno != 0 {
		return nil, nil, 0, errno
	}
	return n.LoopbackNode.Create(ctx, name, flags, mode, out)
}

func (n *gateNode) Tmpfile(ctx context.Context, flags uint32, mode uint32, out *fuse.EntryOut) (*fs.Inode, fs.FileHandle, uint32, syscall.Errno) {
	if errno := n.g.check(ctx, n.hostPath(), lvlWrite, false); errno != 0 {
		return nil, nil, 0, errno
	}
	return n.LoopbackNode.Tmpfile(ctx, flags, mode, out)
}

func (n *gateNode) Mkdir(ctx context.Context, name string, mode uint32, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	if errno := n.g.check(ctx, n.child(name), lvlWrite, false); errno != 0 {
		return nil, errno
	}
	return n.LoopbackNode.Mkdir(ctx, name, mode, out)
}

func (n *gateNode) Mknod(ctx context.Context, name string, mode, rdev uint32, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	if errno := n.g.check(ctx, n.child(name), lvlWrite, false); errno != 0 {
		return nil, errno
	}
	return n.LoopbackNode.Mknod(ctx, name, mode, rdev, out)
}

func (n *gateNode) Symlink(ctx context.Context, target, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	if errno := n.g.check(ctx, n.child(name), lvlWrite, false); errno != 0 {
		return nil, errno
	}
	return n.LoopbackNode.Symlink(ctx, target, name, out)
}

func (n *gateNode) Link(ctx context.Context, target fs.InodeEmbedder, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	if errno := n.g.check(ctx, n.child(name), lvlWrite, false); errno != 0 {
		return nil, errno
	}
	return n.LoopbackNode.Link(ctx, target, name, out)
}

func (n *gateNode) Unlink(ctx context.Context, name string) syscall.Errno {
	if errno := n.g.check(ctx, n.child(name), lvlWrite, false); errno != 0 {
		return errno
	}
	return n.LoopbackNode.Unlink(ctx, name)
}

func (n *gateNode) Rmdir(ctx context.Context, name string) syscall.Errno {
	if errno := n.g.check(ctx, n.child(name), lvlWrite, false); errno != 0 {
		return errno
	}
	return n.LoopbackNode.Rmdir(ctx, name)
}

func (n *gateNode) Rename(ctx context.Context, name string, newParent fs.InodeEmbedder, newName string, flags uint32) syscall.Errno {
	if errno := n.g.check(ctx, n.child(name), lvlWrite, false); errno != 0 {
		return errno
	}
	np, ok := newParent.(*gateNode)
	if !ok {
		return syscall.EXDEV
	}
	if errno := n.g.check(ctx, np.child(newName), lvlWrite, false); errno != 0 {
		return errno
	}
	return n.LoopbackNode.Rename(ctx, name, newParent, newName, flags)
}

func (n *gateNode) Setattr(ctx context.Context, f fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	if f == nil { // through an open handle, the open already answered this
		if errno := n.g.check(ctx, n.hostPath(), lvlWrite, false); errno != 0 {
			return errno
		}
	}
	return n.LoopbackNode.Setattr(ctx, f, in, out)
}

func (n *gateNode) Setxattr(ctx context.Context, attr string, data []byte, flags uint32) syscall.Errno {
	if errno := n.g.check(ctx, n.hostPath(), lvlWrite, false); errno != 0 {
		return errno
	}
	return n.LoopbackNode.Setxattr(ctx, attr, data, flags)
}

func (n *gateNode) Removexattr(ctx context.Context, attr string) syscall.Errno {
	if errno := n.g.check(ctx, n.hostPath(), lvlWrite, false); errno != 0 {
		return errno
	}
	return n.LoopbackNode.Removexattr(ctx, attr)
}

// gateDir lists a directory, leaving out every entry the sandbox isn't
// allowed to know about. That is what keeps `ls`, `find` and friends from
// tripping a question per file.
type gateDir struct {
	inner fs.FileHandle
	g     *gate
	dir   string
}

func (d *gateDir) Readdirent(ctx context.Context) (*fuse.DirEntry, syscall.Errno) {
	r, ok := d.inner.(fs.FileReaddirenter)
	if !ok {
		return nil, syscall.ENOTSUP
	}
	for {
		e, errno := r.Readdirent(ctx)
		if errno != 0 || e == nil {
			return e, errno
		}
		if e.Name == "." || e.Name == ".." || d.g.visible(filepath.Join(d.dir, e.Name)) {
			return e, 0
		}
	}
}

func (d *gateDir) Seekdir(ctx context.Context, off uint64) syscall.Errno {
	if s, ok := d.inner.(fs.FileSeekdirer); ok {
		return s.Seekdir(ctx, off)
	}
	return syscall.ENOTSUP
}

func (d *gateDir) Releasedir(ctx context.Context, flags uint32) {
	if r, ok := d.inner.(fs.FileReleasedirer); ok {
		r.Releasedir(ctx, flags)
	}
}

func (d *gateDir) Fsyncdir(ctx context.Context, flags uint32) syscall.Errno {
	if s, ok := d.inner.(fs.FileFsyncdirer); ok {
		return s.Fsyncdir(ctx, flags)
	}
	return 0
}
