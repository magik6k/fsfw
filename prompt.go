package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// How long a blocked access waits for a human before it is refused.
const askTimeout = 90 * time.Second

type option struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// askReq is one question for the user. Options are ordered safest-first.
type askReq struct {
	ID      int      `json:"id"`
	Session string   `json:"session"`
	Title   string   `json:"title"`
	Lines   []string `json:"lines,omitempty"`
	Hint    string   `json:"hint"`
	Options []option `json:"options"`
}

// wireMsg is the newline-delimited JSON spoken between a session's broker and
// `fsfw approve`.
type wireMsg struct {
	Ask    *askReq `json:"ask,omitempty"`
	Cancel int     `json:"cancel,omitempty"` // request no longer pending
	Answer int     `json:"answer,omitempty"` // request id being answered
	Key    string  `json:"key,omitempty"`
}

type pendingAsk struct {
	req *askReq
	ch  chan string
}

// broker carries questions from the gate and the ssh proxy to whatever can
// reach the user: attached `fsfw approve` terminals, else $FSFW_PROMPT_CMD.
type broker struct {
	session string
	hook    string
	popup   func(context.Context, *askReq) string // ask in the session's own terminal

	mu         sync.Mutex
	nextID     int
	pending    map[int]*pendingAsk
	conns      map[net.Conn]*json.Encoder
	lastNotice time.Time
	hookMu     sync.Mutex
}

func newBroker(session string) *broker {
	return &broker{
		session: session,
		hook:    os.Getenv("FSFW_PROMPT_CMD"),
		pending: make(map[int]*pendingAsk),
		conns:   make(map[net.Conn]*json.Encoder),
	}
}

func (b *broker) listen(path string) error {
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go b.handle(c)
		}
	}()
	return nil
}

func (b *broker) handle(c net.Conn) {
	defer c.Close()
	// A sandboxed process must never be able to approve its own requests.
	if uc, ok := c.(*net.UnixConn); !ok || !peerIsHost(uc) {
		return
	}
	enc := json.NewEncoder(c)
	b.mu.Lock()
	b.conns[c] = enc
	ids := make([]int, 0, len(b.pending))
	for id := range b.pending {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		_ = enc.Encode(wireMsg{Ask: b.pending[id].req})
	}
	b.mu.Unlock()

	dec := json.NewDecoder(c)
	for {
		var m wireMsg
		if dec.Decode(&m) != nil {
			break
		}
		if m.Answer != 0 {
			b.answer(m.Answer, m.Key)
		}
	}
	b.mu.Lock()
	delete(b.conns, c)
	b.mu.Unlock()
}

// peerIsHost reports whether the socket peer runs as us in our own user
// namespace. Anything inside a sandbox lives in a child user namespace.
func peerIsHost(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || cerr != nil {
		return false
	}
	if cred.Uid != uint32(os.Getuid()) {
		return false
	}
	self, err1 := os.Readlink("/proc/self/ns/user")
	peer, err2 := os.Readlink(fmt.Sprintf("/proc/%d/ns/user", cred.Pid))
	return err1 == nil && err2 == nil && self == peer
}

func (b *broker) answer(id int, key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	pa := b.pending[id]
	if pa == nil {
		return
	}
	if key == "" { // dismissed without choosing: same as nobody answering
		select {
		case pa.ch <- "":
		default:
		}
		return
	}
	for _, o := range pa.req.Options {
		if o.Key == key {
			select {
			case pa.ch <- key:
			default:
			}
			return
		}
	}
}

func (b *broker) broadcastLocked(m wireMsg) int {
	for c, enc := range b.conns {
		if enc.Encode(m) != nil {
			delete(b.conns, c)
		}
	}
	return len(b.conns)
}

// ask blocks until the user picks one of opts and returns its key, or ""
// if nobody answered (cancelled, timed out, no way to reach the user).
func (b *broker) ask(ctx context.Context, title string, lines []string, hint string, opts []option) string {
	// Process names, paths and user names in a question come from inside
	// the sandbox, and are about to be written to a terminal.
	title = clean(title)
	lines = append([]string(nil), lines...)
	for i := range lines {
		lines[i] = clean(lines[i])
	}
	opts = append([]option(nil), opts...)
	for i := range opts {
		opts[i].Label = clean(opts[i].Label)
	}

	b.mu.Lock()
	b.nextID++
	req := &askReq{ID: b.nextID, Session: b.session, Title: title, Lines: lines, Hint: hint, Options: opts}
	pa := &pendingAsk{req: req, ch: make(chan string, 1)}
	b.pending[req.ID] = pa
	attached := b.broadcastLocked(wireMsg{Ask: req})
	notice := false
	if attached == 0 && b.hook == "" && b.popup == nil && time.Since(b.lastNotice) > 20*time.Second {
		b.lastNotice = time.Now()
		notice = true
	}
	b.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()

	// Attached approvers always see the question. On top of that, in order
	// of preference: the user's own menu command, a popup in the session's
	// terminal, or failing both a reminder that someone is waiting.
	switch {
	case b.hook != "":
		if attached == 0 {
			// A menu closed without a pick refuses right away rather than
			// leaving the caller hanging until the timeout.
			go func() { b.answer(req.ID, b.runHook(ctx, req)) }()
		}
	case b.popup != nil:
		go func() {
			if k := b.popup(ctx, req); k != "" {
				b.answer(req.ID, k)
			}
		}()
	case notice:
		// \r\n: the terminal may be in raw mode under a TUI.
		fmt.Fprintf(os.Stderr, "\r\n\afsfw: waiting for approval: %s\r\nfsfw: answer by running `fsfw approve` in another terminal\r\n", title)
	}

	var key string
	select {
	case key = <-pa.ch:
	case <-ctx.Done():
	}

	b.mu.Lock()
	delete(b.pending, req.ID)
	b.broadcastLocked(wireMsg{Cancel: req.ID})
	b.mu.Unlock()
	return key
}

// clean replaces control and formatting characters, which could otherwise
// rewrite a question on its way to the screen.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return '?'
		}
		return r
	}, s)
}

// runHook asks via an external menu: option labels go to its stdin one per
// line, the chosen label comes back on stdout (the dmenu/rofi/fzf contract).
func (b *broker) runHook(ctx context.Context, req *askReq) string {
	b.hookMu.Lock()
	defer b.hookMu.Unlock()
	if ctx.Err() != nil {
		return ""
	}
	var in strings.Builder
	for _, o := range req.Options {
		in.WriteString(o.Label + "\n")
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", b.hook)
	cmd.Stdin = strings.NewReader(in.String())
	cmd.Env = append(os.Environ(),
		"FSFW_PROMPT="+req.Title,
		"FSFW_PROMPT_DETAIL="+strings.Join(req.Lines, "\n"),
		"FSFW_SESSION="+req.Session)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	picked := strings.TrimSpace(string(out))
	for _, o := range req.Options {
		if o.Label == picked {
			return o.Key
		}
	}
	return ""
}

// runtimeDir is where sessions keep their sockets (host side).
func runtimeDir() string {
	d := os.Getenv("XDG_RUNTIME_DIR")
	if d == "" {
		d = filepath.Join(os.TempDir(), fmt.Sprintf("fsfw-%d", os.Getuid()))
	}
	return filepath.Join(d, "fsfw")
}

// ---- `fsfw approve`: answer the requests of every running session ----

type approveConn struct {
	path string
	conn net.Conn
	enc  *json.Encoder
}

type approveEvent struct {
	from   *approveConn
	msg    wireMsg
	closed bool
}

type approveItem struct {
	from *approveConn
	req  *askReq
}

func approveMain() int {
	dir := runtimeDir()
	events := make(chan approveEvent, 64)
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	known := make(map[string]*approveConn)
	scan := func() {
		socks, _ := filepath.Glob(filepath.Join(dir, "*", "ctl.sock"))
		for _, s := range socks {
			if known[s] != nil {
				continue
			}
			c, err := net.Dial("unix", s)
			if err != nil {
				removeStaleSession(filepath.Dir(s), err)
				continue
			}
			ac := &approveConn{path: s, conn: c, enc: json.NewEncoder(c)}
			known[s] = ac
			go func() {
				dec := json.NewDecoder(c)
				for {
					var m wireMsg
					if dec.Decode(&m) != nil {
						events <- approveEvent{from: ac, closed: true}
						return
					}
					events <- approveEvent{from: ac, msg: m}
				}
			}()
		}
	}

	var queue []approveItem
	show := func() {
		if len(queue) == 0 {
			return
		}
		r := queue[0].req
		fmt.Printf("\a\n── %s ──\n%s\n", r.Session, r.Title)
		for _, l := range r.Lines {
			fmt.Printf("  %s\n", l)
		}
		fmt.Printf("%s > ", r.Hint)
	}
	drop := func(match func(approveItem) bool) {
		wasHead := len(queue) > 0 && match(queue[0])
		kept := queue[:0]
		for _, it := range queue {
			if !match(it) {
				kept = append(kept, it)
			}
		}
		queue = kept
		if wasHead {
			fmt.Println("(no longer pending)")
			show()
		}
	}

	fmt.Println("fsfw approve: waiting for access requests from sandboxes (Ctrl-C to quit)")
	scan()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			scan()
		case ev := <-events:
			switch {
			case ev.closed:
				ev.from.conn.Close()
				delete(known, ev.from.path)
				drop(func(it approveItem) bool { return it.from == ev.from })
			case ev.msg.Ask != nil:
				queue = append(queue, approveItem{ev.from, ev.msg.Ask})
				if len(queue) == 1 {
					show()
				}
			case ev.msg.Cancel != 0:
				drop(func(it approveItem) bool { return it.from == ev.from && it.req.ID == ev.msg.Cancel })
			}
		case line, ok := <-lines:
			if !ok {
				return 0
			}
			if len(queue) == 0 {
				continue
			}
			cur := queue[0]
			key := strings.TrimSpace(line)
			valid := false
			for _, o := range cur.req.Options {
				valid = valid || o.Key == key
			}
			if !valid {
				fmt.Printf("%s > ", cur.req.Hint)
				continue
			}
			_ = cur.from.enc.Encode(wireMsg{Answer: cur.req.ID, Key: key})
			queue = queue[1:]
			show()
		}
	}
}

// removeStaleSession cleans up after a supervisor that died without tidying.
func removeStaleSession(dir string, dialErr error) {
	if !errors.Is(dialErr, syscall.ECONNREFUSED) {
		return
	}
	pid, err := strconv.Atoi(filepath.Base(dir))
	if err != nil || pid <= 0 {
		return
	}
	if unix.Kill(pid, 0) == unix.ESRCH {
		_ = os.RemoveAll(dir)
	}
}
