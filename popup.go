package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// How long the terminal gets to say where its cursor is.
const cprTimeout = 2 * time.Second

// termProxy sits between the real terminal and the sandboxed command, which
// gets a pty of its own. Bytes are relayed untouched in both directions; the
// point of being in the middle is that fsfw can put a question on the screen
// over whatever the command is showing, and take the keyboard while it is up.
type termProxy struct {
	in, out *os.File // the real terminal
	ptm     *os.File // our end of the command's terminal
	slave   *os.File // the command's end; closed here once it has started
	saved   *unix.Termios
	done    chan struct{} // the command's terminal has closed

	askMu sync.Mutex // one question at a time
	inMu  sync.Mutex // orders what is written to the command's terminal

	mu   sync.Mutex // guards the fields below and every write to out
	esc  escTracker
	sh   *screen // what the command's screen shows; nil if we cannot tell
	pop  *popup
	held []byte // command output kept back while a question is up

	// Asking the terminal where its cursor is, to line the model up with it.
	cprWait  bool      // a report is on its way
	cprFresh bool      // ...and it is the one for the start of the session
	cprSeq   int       // which request it is
	cprAt    time.Time // when we last asked
	cprFails int
	cprHold  []byte    // typed bytes that may be the start of the report
	cprBuf   []byte    // command output since we asked, not yet in the model
	dsrSeen  int       // reports the command asked for itself...
	dsrAt    time.Time // ...and when it last did
}

// newTermProxy returns nil when stdin and stdout are not a terminal, or no
// pty can be had; questions then go to `fsfw approve` as before.
func newTermProxy() *termProxy {
	saved, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS)
	if err != nil {
		return nil
	}
	if _, err := unix.IoctlGetTermios(int(os.Stdout.Fd()), unix.TCGETS); err != nil {
		return nil
	}
	mfd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	n, err := unix.IoctlGetUint32(mfd, unix.TIOCGPTN)
	if err == nil {
		err = unix.IoctlSetPointerInt(mfd, unix.TIOCSPTLCK, 0)
	}
	var sfd int
	if err == nil {
		sfd, err = unix.Open(fmt.Sprintf("/dev/pts/%d", n), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		unix.Close(mfd)
		return nil
	}
	t := &termProxy{in: os.Stdin, out: os.Stdout, saved: saved, done: make(chan struct{}),
		ptm: os.NewFile(uintptr(mfd), "ptmx"), slave: os.NewFile(uintptr(sfd), "pts")}
	// The command's terminal starts out like ours: same settings, same size.
	_ = unix.IoctlSetTermios(sfd, unix.TCSETS, saved)
	if ws, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ); err == nil {
		_ = unix.IoctlSetWinsize(mfd, unix.TIOCSWINSZ, ws)
		if ws.Col > 0 && ws.Row > 0 {
			t.sh = newScreen(int(ws.Col), int(ws.Row))
		}
	}
	return t
}

// start puts the real terminal in raw mode and begins relaying.
func (t *termProxy) start() error {
	raw := *t.saved
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(int(t.in.Fd()), unix.TCSETS, &raw); err != nil {
		return err
	}

	t.mu.Lock()
	t.cprFresh = true
	t.askCursor()
	t.mu.Unlock()

	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGWINCH, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sigs {
			if s != syscall.SIGWINCH {
				t.stop() // never leave the user's terminal raw
				os.Exit(128 + int(s.(syscall.Signal)))
			}
			t.resized()
		}
	}()

	go func() { // command -> terminal
		buf := make([]byte, 32<<10)
		for {
			n, err := t.ptm.Read(buf)
			if n > 0 {
				t.mu.Lock()
				if t.pop != nil {
					t.held = append(t.held, buf[:n]...)
					if len(t.held) > 8<<20 { // runaway output: keep the tail
						t.held = append([]byte(nil), t.held[len(t.held)-(4<<20):]...)
					}
				} else {
					t.emit(buf[:n])
					t.askCursor()
				}
				t.mu.Unlock()
			}
			if err != nil {
				close(t.done)
				return
			}
		}
	}()
	go func() { // terminal -> command, or -> the question
		buf := make([]byte, 4096)
		for {
			n, err := t.in.Read(buf)
			if n > 0 {
				t.input(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	return nil
}

// finish waits for the command's last output, then gives the terminal back.
func (t *termProxy) finish() {
	select {
	case <-t.done:
	case <-time.After(time.Second):
	}
	// A cursor report still on its way would end up typed into the shell
	// we return to; give it a moment to arrive.
	for i := 0; i < 40; i++ {
		t.mu.Lock()
		waiting := t.cprWait
		t.mu.Unlock()
		if !waiting {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.stop()
}

func (t *termProxy) stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pop != nil {
		t.closePopup()
	}
	_ = unix.IoctlSetTermios(int(t.in.Fd()), unix.TCSETS, t.saved)
}

func (t *termProxy) size() (cols, rows int) {
	if ws, err := unix.IoctlGetWinsize(int(t.out.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 0 && ws.Row > 0 {
		return int(ws.Col), int(ws.Row)
	}
	return 80, 24
}

// toCommand passes typed bytes on to the command.
func (t *termProxy) toCommand(p []byte) {
	if len(p) > 0 {
		t.inMu.Lock()
		_, _ = t.ptm.Write(p)
		t.inMu.Unlock()
	}
}

// emit sends command output to the real terminal and keeps our picture of
// the terminal in step with it. Called with t.mu held.
func (t *termProxy) emit(p []byte) {
	if len(p) == 0 {
		return
	}
	_, _ = t.out.Write(p)
	t.esc.feed(p)
	if t.esc.dsr != t.dsrSeen {
		t.dsrSeen, t.dsrAt = t.esc.dsr, time.Now()
	}
	if !t.cprWait {
		t.model(func(s *screen) { s.feed(p) })
		return
	}
	// The report will say where the cursor was before this output.
	t.cprBuf = append(t.cprBuf, p...)
	if len(t.cprBuf) > 4<<20 {
		go t.toCommand(t.cprEnd())
	}
}

// model runs fn on the screen model. A bug in there must not take the session
// down: the model is dropped, and popups go back to using the whole screen.
func (t *termProxy) model(fn func(s *screen)) {
	if t.sh == nil {
		return
	}
	defer func() {
		if recover() != nil {
			t.sh = nil
		}
	}()
	fn(t.sh)
}

// askCursor asks the terminal where its cursor is, if the model has lost
// track: at the start of a session and after the window changed size.
// Called with t.mu held.
func (t *termProxy) askCursor() {
	if t.sh == nil || !t.sh.lost || t.cprWait || t.pop != nil || t.cprFails >= 2 {
		return
	}
	// Not while a report the command asked for itself may be on its way:
	// the two could not be told apart.
	now := time.Now()
	if now.Sub(t.cprAt) < time.Second || now.Sub(t.dsrAt) < 500*time.Millisecond {
		return
	}
	t.cprWait, t.cprAt = true, now
	t.cprSeq++
	seq := t.cprSeq
	_, _ = t.out.WriteString("\x1b[6n")
	time.AfterFunc(cprTimeout, func() {
		t.mu.Lock()
		var typed []byte
		if t.cprWait && t.cprSeq == seq {
			t.cprFails++ // a terminal that does not answer is not asked forever
			typed = t.cprEnd()
		}
		t.mu.Unlock()
		t.toCommand(typed)
	})
}

// cprEnd stops waiting for a cursor report: the model catches up on the
// output it has missed, and typed bytes that were held back as a possible
// report are returned, to be passed on. Called with t.mu held.
func (t *termProxy) cprEnd() (typed []byte) {
	t.cprWait, t.cprFresh = false, false
	buf := t.cprBuf
	t.cprBuf = nil
	t.model(func(s *screen) { s.feed(buf) })
	typed, t.cprHold = t.cprHold, nil
	return typed
}

// cprScan takes the cursor report out of what was typed, and returns the
// rest. Called with t.mu held, while a report is awaited.
func (t *termProxy) cprScan(data []byte) []byte {
	var out []byte
	for _, c := range data {
		h := t.cprHold
		switch {
		case !t.cprWait:
			out = append(out, c)
			continue
		case len(h) == 0 && c != 0x1b:
			out = append(out, c)
			continue
		case len(h) == 0, len(h) == 1 && c == '[', len(h) >= 2 && len(h) < 16 && (c == ';' || c >= '0' && c <= '9'):
			t.cprHold = append(h, c)
			continue
		case len(h) >= 2 && c == 'R':
			row, col, ok := strings.Cut(string(h[2:]), ";")
			y, err1 := strconv.Atoi(row)
			x, err2 := strconv.Atoi(col)
			if ok && err1 == nil && err2 == nil {
				fresh := t.cprFresh
				t.cprFails, t.cprHold = 0, nil
				t.model(func(s *screen) { s.locate(x-1, y-1, fresh) })
				t.cprEnd()
				continue
			}
		}
		// Not a report after all: it was something typed.
		out = append(out, h...)
		t.cprHold = nil
		if c == 0x1b {
			t.cprHold = []byte{c}
		} else {
			out = append(out, c)
		}
	}
	return out
}

// resized handles the real terminal changing size.
func (t *termProxy) resized() {
	ws, err := unix.IoctlGetWinsize(int(t.out.Fd()), unix.TIOCGWINSZ)
	if err == nil {
		_ = unix.IoctlSetWinsize(int(t.ptm.Fd()), unix.TIOCSWINSZ, ws)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	cols, rows := t.size()
	t.model(func(s *screen) { s.resize(cols, rows) })
	p := t.pop
	if p == nil {
		t.askCursor()
		return
	}
	// The terminal has rearranged its content, the question included. Wipe
	// where it was as well as can be done, and draw it for the new size.
	if p.mode != popBorrow {
		_, _ = t.out.WriteString(p.blank())
	}
	top := p.top
	p.measure(cols, rows)
	if p.mode == popOverlay {
		p.top = max(min(top, rows-p.h), 0)
	}
	t.draw()
}

// escTracker follows the command's output just closely enough to know three
// things: whether it is on the alternate screen, whether it hid the cursor,
// and whether it asked the terminal for a report.
type escTracker struct {
	state  int // 0 text, 1 after ESC, 2 inside CSI
	params []byte
	alt    bool
	hidden bool
	dsr    int
}

func (e *escTracker) feed(p []byte) {
	for _, c := range p {
		switch e.state {
		case 0:
			if c == 0x1b {
				e.state = 1
			}
		case 1:
			switch c {
			case '[':
				e.state, e.params = 2, e.params[:0]
			case 'c': // full reset
				e.alt, e.hidden, e.state = false, false, 0
			case 0x1b:
			default:
				e.state = 0
			}
		case 2:
			switch {
			case c >= 0x40 && c <= 0x7e:
				e.csi(c)
				e.state = 0
			case c == 0x1b:
				e.state = 1
			case len(e.params) < 64:
				e.params = append(e.params, c)
			}
		}
	}
}

func (e *escTracker) csi(final byte) {
	if final == 'n' {
		e.dsr++
	}
	if (final != 'h' && final != 'l') || len(e.params) == 0 || e.params[0] != '?' {
		return
	}
	for _, mode := range strings.Split(string(e.params[1:]), ";") {
		switch mode {
		case "1049", "1047", "47":
			e.alt = final == 'h'
		case "25":
			e.hidden = final == 'l'
		}
	}
}

// How a question gets onto the screen.
const (
	// Drawn over part of the command's screen; what it covers is repainted
	// from the model afterwards. The rest of the screen stays visible.
	popOverlay = iota
	// The model cannot say what is on the rows needed. The terminal's other
	// screen is borrowed for the question instead; switching back restores
	// everything, but the command's screen is out of sight meanwhile.
	popBorrow
	// As popBorrow, but the command is itself a full-screen program on that
	// other screen: draw over it, and have it repaint itself afterwards.
	popNudge
)

// popup is one question on the screen.
type popup struct {
	req    *askReq
	scopes int  // how many scopes the question offers
	sel    int  // the scope currently picked, 1-based
	focus  bool // has the keyboard
	answer chan string

	// The hint blinks red when something is typed that the question did
	// not take.
	red        bool // right now
	flashing   bool
	flashUntil time.Time

	mode            int
	top, left, w, h int // the box, border included, counted from 0
	inner           int // width the text is wrapped to
	// Terminal settings that were switched off for drawing, to put back.
	sync, insert, charset bool

	// keyboard parser state
	kstate int // 0 text, 1 after ESC, 2 CSI, 3 string (OSC/DCS/...), 4 SS3
	seq    []byte
	skip   int  // raw bytes of a legacy mouse report still to drop
	paste  bool // inside a bracketed paste
}

const (
	popLabel   = " fsfw: permission request "
	popWaiting = " Ctrl-\\ to answer "
	popReady   = " press a key (Esc: not now) "

	popFrame   = "\x1b[0;30;43m"   // black on yellow: waiting for Ctrl-\
	popFrameOn = "\x1b[0;30;42m"   // black on green: has the keyboard
	popAlarm   = "\x1b[0;1;37;41m" // white on red
	popText    = "\x1b[0;7m"       // reverse video: follows the terminal's theme
	popStrong  = "\x1b[0;1;7m"

	// The red blink: how long each phase lasts, and for how long it goes on
	// after the last stray key.
	popFlash    = 150 * time.Millisecond
	popFlashFor = 1050 * time.Millisecond
)

// Box-drawing characters: tl, tr, bl, br, horizontal, vertical.
var popBox = func() [6]string {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := strings.ToLower(os.Getenv(k)); v != "" {
			if !strings.Contains(v, "utf-8") && !strings.Contains(v, "utf8") {
				return [6]string{"+", "+", "+", "+", "-", "|"}
			}
			break
		}
	}
	return [6]string{"╔", "╗", "╚", "╝", "═", "║"}
}()

type popLine struct {
	text   string
	strong bool
}

// lines lays the question out for a given text width.
func (p *popup) lines(inner int) []popLine {
	var out []popLine
	for _, l := range wrapText(p.req.Title, inner) {
		out = append(out, popLine{l, true})
	}
	for _, l := range p.req.Lines {
		mark := "  "
		if p.scopes > 1 && strings.HasPrefix(l, fmt.Sprintf("scope %d:", p.sel)) {
			mark = "> "
		}
		for _, part := range wrapText(l, inner-2) {
			out = append(out, popLine{mark + part, false})
			mark = "  "
		}
	}
	out = append(out, popLine{})
	hint := strings.Replace(p.req.Hint, " (+scope, e.g. a2)", "", 1)
	if p.scopes > 1 {
		hint = fmt.Sprintf("1-%d picks the scope, then: %s", p.scopes, hint)
	}
	for _, l := range wrapText(hint, inner) {
		out = append(out, popLine{l, false})
	}
	return out
}

// measure sizes the box to its content and centres it.
func (p *popup) measure(cols, rows int) {
	p.inner = max(min(cols, 84)-4, 1)
	body := p.lines(p.inner)
	w := max(textWidth(popLabel), textWidth(popWaiting), textWidth(popReady))
	for _, l := range body {
		w = max(w, textWidth(l.text))
	}
	p.w = min(min(w, p.inner)+4, cols)
	p.h = min(len(body)+2, rows)
	p.left, p.top = (cols-p.w)/2, (rows-p.h)/2
}

// blank returns what clears the box off the screen, leaving spaces.
func (p *popup) blank() string {
	var b strings.Builder
	b.WriteString("\x1b[0m")
	for i := 0; i < p.h; i++ {
		fmt.Fprintf(&b, "\x1b[%d;%dH%s", p.top+i+1, p.left+1, strings.Repeat(" ", p.w))
	}
	return b.String()
}

// ask shows a question over the command's screen and returns the chosen
// option key, or "" if ctx ended first (answered elsewhere, or timed out).
func (t *termProxy) ask(ctx context.Context, req *askReq) string {
	t.askMu.Lock()
	defer t.askMu.Unlock()
	if ctx.Err() != nil {
		return ""
	}
	p := &popup{req: req, scopes: 1, sel: 1, answer: make(chan string, 1)}
	for _, o := range req.Options {
		if len(o.Key) == 2 && o.Key[1] >= '2' && o.Key[1] <= '9' && int(o.Key[1]-'0') > p.scopes {
			p.scopes = int(o.Key[1] - '0')
		}
	}

	t.mu.Lock()
	t.openPopup(p)
	t.mu.Unlock()

	var key string
	select {
	case key = <-p.answer:
	case <-ctx.Done():
	}

	t.mu.Lock()
	if t.pop == p {
		t.closePopup()
	}
	t.mu.Unlock()
	return key
}

// openPopup decides where and how the question goes on the screen, and puts
// it there. Called with t.mu held.
func (t *termProxy) openPopup(p *popup) {
	cols, rows := t.size()
	p.measure(cols, rows)
	p.mode = popBorrow
	if t.esc.alt {
		p.mode = popNudge
	}
	origin := false
	t.model(func(s *screen) {
		if !t.cprWait && !s.lost && s.cols == cols && s.rows == rows {
			if top := s.spot(p.h); top >= 0 {
				p.mode, p.top = popOverlay, top
			}
		}
		p.sync, p.insert, origin = s.sync, s.insert, s.origin
		p.charset = s.cs != [2]byte{'B', 'B'} || s.gl != 0
	})

	// Set aside whatever state of the terminal would get in the way of
	// drawing. Saving the cursor (ESC 7) covers position, colours, character
	// set and pending line wrap; the rest is put back by hand in closePopup.
	var b strings.Builder
	if p.sync {
		b.WriteString("\x1b[?2026l") // or nothing would show until the command's update ends
	}
	if p.mode == popBorrow {
		b.WriteString("\x1b[?1049h")
	} else {
		b.WriteString("\x1b7")
		if origin {
			b.WriteString("\x1b[?6l")
		}
	}
	if p.insert {
		b.WriteString("\x1b[4l")
	}
	if p.charset {
		b.WriteString("\x1b(B\x0f")
	}
	_, _ = t.out.WriteString(b.String())
	t.pop = p
	t.draw()
}

// closePopup takes the question off the screen. Called with t.mu held.
func (t *termProxy) closePopup() {
	p := t.pop
	t.pop = nil

	var b strings.Builder
	b.WriteString("\x1b[?2026h\x1b[0m")
	nudge := p.mode == popNudge
	switch p.mode {
	case popBorrow:
		b.WriteString("\x1b[?1049l")
	case popOverlay:
		under := ""
		t.model(func(s *screen) {
			var rows strings.Builder
			for y := p.top; y < p.top+p.h; y++ {
				if y >= s.rows || p.left+p.w > s.cols || !s.lines[y].known {
					return
				}
				rows.WriteString(s.paint(y, p.left, p.left+p.w))
			}
			under = rows.String()
		})
		if under == "" {
			// The window changed size under the question: what was there
			// is anyone's guess. Clear it, and ask the command to redraw.
			under, nudge = p.blank(), true
		}
		b.WriteString(under)
		b.WriteString("\x1b[0m\x1b8")
	default:
		b.WriteString("\x1b8")
	}
	if p.insert {
		b.WriteString("\x1b[4h")
	}
	t.model(func(s *screen) {
		var m strings.Builder
		if p.charset {
			fmt.Fprintf(&m, "\x1b(%c\x1b)%c", s.cs[0], s.cs[1])
			if s.gl == 1 {
				m.WriteByte(0x0e)
			}
		}
		m.WriteString(s.resave())
		b.WriteString(m.String())
	})
	if t.esc.hidden {
		b.WriteString("\x1b[?25l")
	} else {
		b.WriteString("\x1b[?25h")
	}
	if !p.sync {
		b.WriteString("\x1b[?2026l")
	}
	_, _ = t.out.WriteString(b.String())

	held := t.held
	t.held = nil
	t.emit(held)
	t.askCursor()

	if nudge {
		// A size change makes a program redraw itself, which wipes what
		// is left of the question.
		go func() {
			fd := int(t.ptm.Fd())
			ws, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
			if err != nil {
				return
			}
			other := *ws
			if other.Row > 1 {
				other.Row--
			} else {
				other.Row++
			}
			_ = unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &other)
			time.Sleep(30 * time.Millisecond)
			_ = unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, ws)
		}()
	}
}

// draw paints the question: a framed box, nothing outside it touched.
// Called with t.mu held.
func (t *termProxy) draw() {
	p := t.pop
	body := p.lines(p.inner)
	if len(body) > p.h-2 {
		body = body[:max(p.h-2, 0)]
	}
	tl, tr, bl, br, hz, vt := popBox[0], popBox[1], popBox[2], popBox[3], popBox[4], popBox[5]
	span := p.w - 2 // between the corners
	rule := func(n int) string { return strings.Repeat(hz, max(n, 0)) }

	var b strings.Builder
	b.WriteString("\x1b[?2026h\x1b[?25l")
	if p.mode == popBorrow {
		b.WriteString("\x1b[0m\x1b[2J")
	}
	frame, hint := popFrame, popFrame
	switch {
	case p.focus:
		frame, hint = popFrameOn, popFrameOn
	case p.red:
		hint = popAlarm
	}
	at := func(i int) { fmt.Fprintf(&b, "\x1b[%d;%dH%s", p.top+i+1, p.left+1, frame) }

	label := clipText(popLabel, span-2)
	at(0)
	b.WriteString(tl + hz + label + rule(span-1-textWidth(label)) + tr)
	for i, l := range body {
		style := popText
		if l.strong {
			style = popStrong
		}
		at(i + 1)
		b.WriteString(vt + style + " " + padText(l.text, span-2) + " " + frame + vt)
	}
	status := popWaiting
	if p.focus {
		status = popReady
	}
	status = clipText(status, span-2)
	if p.h > 1 {
		at(p.h - 1)
		b.WriteString(bl + rule(span-1-textWidth(status)) + hint + status + frame + hz + br)
	}
	b.WriteString("\x1b[0m\x1b[?2026l")
	_, _ = t.out.WriteString(b.String())
}

func textWidth(s string) (n int) {
	for _, r := range s {
		n += runeWidth(r)
	}
	return n
}

// clipText cuts s down to at most n columns.
func clipText(s string, n int) string {
	w := 0
	for i, r := range s {
		if w += runeWidth(r); w > n {
			return s[:i]
		}
	}
	return s
}

// padText makes s exactly n columns wide.
func padText(s string, n int) string {
	s = clipText(s, n)
	return s + strings.Repeat(" ", max(n-textWidth(s), 0))
}

// wrapText breaks s into lines of at most n columns, at spaces where it can.
func wrapText(s string, n int) []string {
	n = max(n, 8)
	var lines []string
	for textWidth(s) > n {
		cut := len(clipText(s, n))
		if s[cut] != ' ' {
			if i := strings.LastIndexByte(s[:cut], ' '); i > cut/2 {
				cut = i
			}
		}
		lines = append(lines, s[:cut])
		s = strings.TrimLeft(s[cut:], " ")
	}
	return append(lines, s)
}

// input handles bytes typed at the real terminal.
//
// A question on the screen does not take the keyboard by itself: whoever is
// typing may not be looking at it, and a letter meant for the command must
// never count as an answer. Typing keeps going to the command until Ctrl-\
// is pressed; from then on keys go to the question, until it is answered or
// Esc hands the keyboard back.
func (t *termProxy) input(data []byte) {
	t.mu.Lock()
	if t.cprWait {
		data = t.cprScan(data)
	}
	p := t.pop
	if p == nil {
		t.mu.Unlock()
		t.toCommand(data)
		return
	}
	var fwd []byte
	had, stray := p.focus, false
	for len(data) > 0 {
		if p.focus {
			var out []byte
			out, data = t.keys(p, data)
			fwd = append(fwd, out...)
			continue
		}
		i, j := focusKey(data)
		if i < 0 {
			stray = isTyping(data)
			fwd = append(fwd, data...)
			break
		}
		fwd = append(fwd, data[:i]...)
		data = data[j:]
		p.focus = true
	}
	switch {
	case t.pop != p:
	case p.focus != had:
		t.draw() // the frame shows who has the keyboard
	case stray:
		t.flash(p)
	}
	t.mu.Unlock()
	t.toCommand(fwd)
}

// flash makes the "Ctrl-\ to answer" hint blink red for a moment: something
// was typed, and it went to the command, not to the question. Called with
// t.mu held.
func (t *termProxy) flash(p *popup) {
	p.flashUntil = time.Now().Add(popFlashFor)
	if !p.flashing {
		p.flashing = true
		t.flashStep(p)
	}
}

func (t *termProxy) flashStep(p *popup) {
	if t.pop != p {
		return
	}
	p.red = !p.red
	if p.focus || time.Now().After(p.flashUntil) {
		p.red, p.flashing = false, false
	}
	t.draw()
	if p.flashing {
		time.AfterFunc(popFlash, func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.flashStep(p)
		})
	}
}

// isTyping reports whether typed bytes hold a key press, as opposed to only
// what a terminal sends by itself: replies to queries, focus changes, mouse
// reports.
func isTyping(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != 0x1b || i+1 >= len(data) {
			return true // an ordinary key, or Esc on its own
		}
		j := i + 2
		switch data[i+1] {
		case '[':
			for j < len(data) && (data[j] < 0x40 || data[j] > 0x7e) {
				j++
			}
			if j >= len(data) {
				return false
			}
			switch data[j] {
			case 'R', 'c', 'y', 'n', 't', 'I', 'O', 'm':
			case 'M':
				if j == i+2 {
					j += 3 // old-style mouse report: three more bytes
				}
			default:
				return true // arrows, function keys, keys in the kitty encoding
			}
		case ']', 'P', '_', '^': // a reply in string form, up to BEL or ESC \
			for j < len(data) && data[j] != 0x07 && (data[j] != '\\' || data[j-1] != 0x1b) {
				j++
			}
		default:
			return true // Alt and a key
		}
		i = j
	}
	return false
}

// focusKey finds Ctrl-\ in typed bytes, in any of the ways a terminal may
// send it, and returns where it starts and ends (-1 if it is not there).
func focusKey(data []byte) (start, end int) {
	for i := 0; i < len(data); i++ {
		if data[i] == 0x1c {
			return i, i + 1
		}
		if data[i] != 0x1b || i+1 >= len(data) || data[i+1] != '[' {
			continue
		}
		j := i + 2
		for j < len(data) && (data[j] < 0x40 || data[j] > 0x7e) {
			j++
		}
		if j < len(data) && isFocusKey(string(data[i+2:j]), data[j]) {
			return i, j + 1
		}
		i = min(j, len(data)-1)
	}
	return -1, -1
}

// isFocusKey recognises Ctrl-\ as a CSI sequence: "92;5u" in the kitty
// keyboard encoding, "27;5;92~" in xterm's.
func isFocusKey(params string, final byte) bool {
	if final == '~' {
		return params == "27;5;92"
	}
	code, rest, _ := strings.Cut(params, ";")
	code, _, _ = strings.Cut(code, ":")
	mods, event, _ := strings.Cut(rest, ":")
	m, _ := strconv.Atoi(mods)
	// modifiers are 1 + a bit set; 4 is Ctrl, 64 and 128 are the lock keys
	return final == 'u' && code == "92" && m > 0 && (m-1)&63 == 4 && event != "3"
}

// keys feeds typed bytes to a question that has the keyboard. Keys are
// consumed; replies the terminal sends to queries from the command (cursor
// position, device attributes, colours) are returned in fwd so they still
// reach it. If the keyboard is handed back, rest is what was typed after.
func (t *termProxy) keys(p *popup, data []byte) (fwd, rest []byte) {
	release := func(i int) ([]byte, []byte) {
		p.focus, p.kstate = false, 0
		return fwd, data[i+1:]
	}
	for i, c := range data {
		if p.skip > 0 {
			p.skip--
			continue
		}
		switch p.kstate {
		case 0:
			switch {
			case c == 0x1b:
				p.kstate, p.seq = 1, append(p.seq[:0], c)
			case p.paste:
			case c == 0x1c: // Ctrl-\ again
				return release(i)
			case c == 0x03: // ^C
				t.key(p, 'n')
			case c >= 0x20 && c < 0x7f:
				t.key(p, rune(c))
			}
		case 1:
			p.seq = append(p.seq, c)
			switch c {
			case '[':
				p.kstate = 2
			case ']', 'P', '_', '^':
				p.kstate = 3
			case 'O':
				p.kstate = 4
			default: // Alt+key
				p.kstate = 0
			}
		case 2:
			p.seq = append(p.seq, c)
			if c < 0x40 || c > 0x7e {
				continue
			}
			p.kstate = 0
			params := string(p.seq[2 : len(p.seq)-1])
			switch {
			case isFocusKey(params, c), c == 'u' && (params == "27" || strings.HasPrefix(params, "27;1")):
				return release(i) // Ctrl-\ again, or Esc in the kitty encoding
			case c == '~' && params == "200":
				p.paste = true
			case c == '~' && params == "201":
				p.paste = false
			case c == 'M' && params == "":
				p.skip = 3 // legacy mouse report: three raw bytes follow
			case c == 'u': // a key in the kitty keyboard encoding
				if r, ok := kittyKey(params); ok && !p.paste {
					t.key(p, r)
				}
			case c == 'c', c == 'y', c == 'R', c == 'n', c == 't': // replies to queries, not keys
				fwd = append(fwd, p.seq...)
			}
		case 3:
			p.seq = append(p.seq, c)
			n := len(p.seq)
			if c == 0x07 || (c == '\\' && p.seq[n-2] == 0x1b) || n > 4096 {
				fwd = append(fwd, p.seq...)
				p.kstate = 0
			}
		case 4:
			p.kstate = 0
		}
	}
	if p.kstate == 1 && !p.paste {
		// Esc with nothing after it: the key itself, not the start of a sequence.
		return release(len(data) - 1)
	}
	return fwd, nil
}

// kittyKey decodes "codepoint[;modifiers[:event]]" into a plain character.
func kittyKey(params string) (rune, bool) {
	code, rest, _ := strings.Cut(params, ";")
	code, _, _ = strings.Cut(code, ":")
	n, err := strconv.Atoi(code)
	if err != nil || n < 0x20 || n >= 0x7f {
		return 0, false
	}
	mods, event, _ := strings.Cut(rest, ":")
	if event == "3" { // key release
		return 0, false
	}
	r := rune(n)
	if m, err := strconv.Atoi(mods); err == nil && (m-1)&1 != 0 && r >= 'a' && r <= 'z' {
		r -= 'a' - 'A' // shift
	}
	return r, true
}

// key applies one keypress to the question. Called with t.mu held.
func (t *termProxy) key(p *popup, r rune) {
	if p.scopes > 1 && r >= '1' && int(r-'0') <= p.scopes {
		p.sel = int(r - '0')
		t.draw()
		return
	}
	choices := []string{string(r)}
	if p.sel > 1 {
		choices = []string{string(r) + strconv.Itoa(p.sel), string(r)}
	}
	for _, k := range choices {
		for _, o := range p.req.Options {
			if o.Key == k {
				select {
				case p.answer <- k:
				default:
				}
				return
			}
		}
	}
}
