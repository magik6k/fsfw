package main

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/width"
)

// screen is a model of what the command's terminal shows: just enough of a
// terminal emulator to know which character sits in which cell. fsfw relays
// the command's output untouched; the model exists only so that a popup can
// be drawn over part of the screen and the cells under it put back after.
//
// Rows the model cannot vouch for (whatever was on screen before the session
// started, or before the window changed size) are marked unknown and never
// repainted; a popup that would need them uses the whole screen instead.
type screen struct {
	cols, rows int
	grid       [2][]*line // normal and alternate screen
	lines      []*line    // the one in use
	alt        bool

	x, y     int
	pen      pen
	wrap     bool    // cursor is past the last column: the next character wraps first
	cs       [2]byte // character sets G0 and G1 ('B' ASCII, '0' line drawing)
	gl       int     // which of the two is in use
	origin   bool    // rows are counted from the top of the scroll region
	saved    [2]savedCursor
	top, bot int // scroll region, inclusive

	insert bool // typed characters push the rest of the line right
	noWrap bool
	sync   bool // the command is in the middle of a synchronised update
	tabs   []bool
	lost   bool // the real cursor position is not known

	state int
	inter byte
	par   []byte
	utf   []byte
	last  rune
}

type color uint32 // 0 default, colIndexed|n palette entry, colRGB|rgb direct

const (
	colIndexed color = 1 << 24
	colRGB     color = 2 << 24
)

type pen struct {
	fg, bg, ul color
	attr       uint8 // bit i set: sgrCode[i] is on
	under      uint8 // underline style, 0 (none) to 5
}

var (
	sgrCode  = [8]int{1, 2, 3, 5, 7, 8, 9, 53} // bold faint italic blink reverse hidden strike overline
	sgrSet   = map[int]uint8{1: 1, 2: 2, 3: 4, 5: 8, 6: 8, 7: 16, 8: 32, 9: 64, 53: 128}
	sgrClear = map[int]uint8{22: 3, 23: 4, 25: 8, 27: 16, 28: 32, 29: 64, 55: 128}
)

type cell struct {
	r    rune   // 0: nothing written here
	comb string // combining characters on top of r
	w    uint8  // columns taken: 1, 2, or 0 for the right half of a wide character
	pen  pen
}

type line struct {
	c     []cell
	known bool // everything on this row was drawn while we were watching
}

type savedCursor struct {
	x, y   int
	pen    pen
	wrap   bool
	cs     [2]byte
	gl     int
	origin bool
	set    bool // holds something
	open   bool // saved and not restored since
	stale  bool // from before the screen changed size, or while the position was unknown
}

const (
	psGround = iota
	psEsc
	psEscInter
	psCSI
	psStr
	psStrEsc
)

// DEC special graphics, for the characters 0x60 to 0x7e.
var decGraphics = []rune("◆▒␉␌␍␊°±␤␋┘┐┌└┼⎺⎻─⎼⎽├┤┴┬│≤≥π≠£·")

func newScreen(cols, rows int) *screen {
	s := &screen{cs: [2]byte{'B', 'B'}}
	s.resize(cols, rows)
	return s
}

// resize is called when the window changes size. How a terminal rearranges
// its content then differs from one to the next, so nothing is known after.
func (s *screen) resize(cols, rows int) {
	s.cols, s.rows = max(cols, 1), max(rows, 1)
	for g := range s.grid {
		s.grid[g] = make([]*line, s.rows)
		for y := range s.grid[g] {
			l := &line{c: make([]cell, s.cols)}
			s.wipe(l)
			l.known = false
			s.grid[g][y] = l
		}
		s.saved[g].stale = true
	}
	s.lines = s.grid[s.gi()]
	s.top, s.bot = 0, s.rows-1
	s.x, s.y = min(s.x, s.cols-1), min(s.y, s.rows-1)
	s.wrap, s.lost = false, true
	s.tabs = make([]bool, s.cols)
	for i := range s.tabs {
		s.tabs[i] = i%8 == 0
	}
}

func (s *screen) gi() int {
	if s.alt {
		return 1
	}
	return 0
}

// locate tells the model where the terminal says its cursor is. At the start
// of a session the cursor is on a fresh line with nothing below it.
func (s *screen) locate(x, y int, fresh bool) {
	if s.origin {
		y += s.top
	}
	s.x, s.y = min(max(x, 0), s.cols-1), min(max(y, 0), s.rows-1)
	s.wrap, s.lost = false, false
	if fresh {
		for i := s.y; i < s.rows; i++ {
			s.lines[i].known = i > s.y || s.x == 0
		}
	}
}

// spot picks rows for a popup h rows tall: right below the cursor if there is
// room (usually empty space, with what led up to the question still in view
// above), else as far up as possible (the oldest output). Only rows whose
// content is known qualify; -1 if there are none.
func (s *screen) spot(h int) int {
	known := func(top int) bool {
		if h < 1 || top < 0 || top+h > s.rows {
			return false
		}
		for _, l := range s.lines[top : top+h] {
			if !l.known {
				return false
			}
		}
		return true
	}
	if known(s.y + 1) {
		return s.y + 1
	}
	for top := 0; top+h <= s.rows; top++ {
		if known(top) {
			return top
		}
	}
	return -1
}

// paint returns what to send to the terminal to make columns [x0,x1) of row y
// look the way the model has them.
func (s *screen) paint(y, x0, x1 int) string {
	c := s.lines[y].c
	x0, x1 = max(x0, 0), min(x1, s.cols)
	for x0 > 0 && c[x0].w == 0 {
		x0--
	}
	for x1 < s.cols && c[x1].w == 0 {
		x1++
	}
	// Cells at the end of the row that nothing was ever written to are
	// erased rather than filled with spaces, so they stay empty for the
	// terminal's selection and reflow.
	end := s.cols
	for end > 0 && c[end-1] == (cell{w: 1}) {
		end--
	}
	stop := x1
	if end < x1 {
		stop = max(end, x0)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\x1b[%d;%dH\x1b[0m", y+1, x0+1)
	var cur pen
	for x := x0; x < stop; x++ {
		cl := c[x]
		if cl.w == 0 {
			continue
		}
		if cl.pen != cur {
			cur = cl.pen
			b.WriteString(cur.seq())
		}
		if cl.r == 0 {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(cl.r)
		b.WriteString(cl.comb)
		// Terminals disagree about the width of some characters; say
		// where the next one goes instead of relying on it.
		if next := x + int(cl.w); (cl.r >= 0x300 || cl.comb != "") && next < s.cols {
			fmt.Fprintf(&b, "\x1b[%dG", next+1)
		}
	}
	if stop < x1 {
		b.WriteString("\x1b[0m\x1b[K")
	}
	return b.String()
}

// resave deals with the terminal having a single slot for a saved cursor
// (ESC 7), which a popup uses and so overwrites. If the command has a save of
// its own pending, it is put back into the slot. Otherwise the slot is made
// to hold the current state, and the model is told so.
func (s *screen) resave() string {
	sv := &s.saved[s.gi()]
	if !sv.open || sv.stale || s.lost || s.origin {
		open := sv.open
		s.save()
		sv.open = open
		return "\x1b7"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\x1b[%d;%dH%s\x1b7", sv.y+1, sv.x+1, sv.pen.seq())
	if s.wrap {
		b.WriteString(s.paint(s.y, s.cols-1, s.cols)) // printing in the last column leaves the wrap pending again
	} else {
		fmt.Fprintf(&b, "\x1b[%d;%dH", s.y+1, s.x+1)
	}
	b.WriteString(s.pen.seq())
	return b.String()
}

// seq returns the SGR sequence that selects exactly this pen.
func (p pen) seq() string {
	var b strings.Builder
	b.WriteString("\x1b[0")
	for i, code := range sgrCode {
		if p.attr&(1<<i) != 0 {
			fmt.Fprintf(&b, ";%d", code)
		}
	}
	switch p.under {
	case 0:
	case 1:
		b.WriteString(";4")
	case 2:
		b.WriteString(";21")
	default:
		fmt.Fprintf(&b, ";4:%d", p.under)
	}
	for _, c := range []struct {
		c            color
		base, bright int
	}{{p.fg, 30, 90}, {p.bg, 40, 100}} {
		n := int(c.c & 0xffffff)
		switch {
		case c.c&colRGB != 0:
			fmt.Fprintf(&b, ";%d;2;%d;%d;%d", c.base+8, n>>16, n>>8&0xff, n&0xff)
		case c.c&colIndexed == 0:
		case n < 8:
			fmt.Fprintf(&b, ";%d", c.base+n)
		case n < 16:
			fmt.Fprintf(&b, ";%d", c.bright+n-8)
		default:
			fmt.Fprintf(&b, ";%d;5;%d", c.base+8, n)
		}
	}
	if n := int(p.ul & 0xffffff); p.ul&colRGB != 0 {
		fmt.Fprintf(&b, ";58:2::%d:%d:%d", n>>16, n>>8&0xff, n&0xff)
	} else if p.ul&colIndexed != 0 {
		fmt.Fprintf(&b, ";58:5:%d", n)
	}
	b.WriteByte('m')
	return b.String()
}

// runeWidth is the number of columns a character takes, the way most
// terminals count: per code point, wide for East Asian wide characters and
// emoji, nothing for combining marks.
func runeWidth(r rune) int {
	switch {
	case r < 0x20 || (r >= 0x7f && r < 0xa0):
		return 0
	case r < 0x300:
		return 1
	case unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf), r >= 0x1160 && r <= 0x11ff:
		return 0
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	}
	return 1
}

// feed takes the next bytes of the command's output.
func (s *screen) feed(p []byte) {
	for _, b := range p {
		if len(s.utf) > 0 {
			if b&0xc0 == 0x80 {
				s.utf = append(s.utf, b)
				if utf8.FullRune(s.utf) || len(s.utf) >= utf8.UTFMax {
					r, _ := utf8.DecodeRune(s.utf)
					s.utf = s.utf[:0]
					s.put(r)
				}
				continue
			}
			s.utf = s.utf[:0]
			s.put(utf8.RuneError)
		}
		switch s.state {
		case psGround:
			switch {
			case b == 0x1b:
				s.state, s.inter = psEsc, 0
			case b < 0x20 || b == 0x7f:
				s.control(b)
			case b < 0x80:
				s.put(rune(b))
			case b >= 0xc0:
				s.utf = append(s.utf, b)
			default:
				s.put(utf8.RuneError)
			}
		case psStr: // OSC, DCS and friends: skipped up to their terminator
			switch b {
			case 0x1b:
				s.state = psStrEsc
			case 0x07, 0x18, 0x1a:
				s.state = psGround
			}
		case psStrEsc:
			s.state = psGround
			if b != '\\' {
				s.state, s.inter = psEsc, 0
				s.seqByte(b)
			}
		default:
			s.seqByte(b)
		}
	}
}

// seqByte handles a byte inside an escape sequence.
func (s *screen) seqByte(b byte) {
	switch {
	case b == 0x1b:
		s.state, s.inter = psEsc, 0
	case b == 0x18 || b == 0x1a:
		s.state = psGround
	case b < 0x20:
		s.control(b)
	case b >= 0x7f:
		if s.state != psCSI {
			s.state = psGround
		}
	case s.state == psCSI:
		switch {
		case b >= 0x40:
			s.state = psGround
			s.csi(b)
		case b >= 0x30:
			if len(s.par) < 64 {
				s.par = append(s.par, b)
			}
		default:
			s.inter = b
		}
	case b < 0x30:
		s.state, s.inter = psEscInter, b
	case s.state == psEscInter:
		s.state = psGround
		switch {
		case s.inter == '(':
			s.cs[0] = b
		case s.inter == ')':
			s.cs[1] = b
		case s.inter == '#' && b == '8': // screen alignment test
			for _, l := range s.lines {
				s.wipe(l)
				for i := range l.c {
					l.c[i].r = 'E'
				}
			}
		}
	default:
		s.state = psGround
		switch b {
		case '[':
			s.state, s.par, s.inter = psCSI, s.par[:0], 0
		case ']', 'P', 'X', '^', '_':
			s.state = psStr
		case '7':
			s.save()
		case '8':
			s.restore()
		case 'D':
			s.index()
		case 'E':
			s.x, s.wrap = 0, false
			s.index()
		case 'M':
			s.rindex()
		case 'H':
			s.tabs[s.x] = true
		case 'c':
			s.reset()
		}
	}
}

func (s *screen) control(b byte) {
	switch b {
	case 0x08:
		s.x, s.wrap = max(s.x-1, 0), false
	case 0x09:
		s.tab(1)
	case 0x0a, 0x0b, 0x0c:
		s.index()
	case 0x0d:
		s.x, s.wrap = 0, false
	case 0x0e:
		s.gl = 1
	case 0x0f:
		s.gl = 0
	}
}

func (s *screen) csi(final byte) {
	par := string(s.par)
	var priv byte
	if par != "" && par[0] >= '<' {
		priv, par = par[0], par[1:]
	}
	args := strings.Split(par, ";")
	arg := func(i int) int {
		if i >= len(args) {
			return 0
		}
		head, _, _ := strings.Cut(args[i], ":")
		n, _ := strconv.Atoi(head)
		return min(max(n, 0), 1<<15)
	}
	switch {
	case priv == '?' && s.inter == 0 && (final == 'h' || final == 'l'):
		for i := range args {
			s.mode(arg(i), final == 'h')
		}
		return
	case priv != 0:
		return
	case s.inter == '!' && final == 'p': // soft reset
		s.insert, s.origin, s.noWrap = false, false, false
		s.top, s.bot = 0, s.rows-1
		s.pen, s.cs, s.gl = pen{}, [2]byte{'B', 'B'}, 0
		s.saved[s.gi()] = savedCursor{}
		return
	case s.inter != 0:
		return
	}

	n := max(arg(0), 1)
	c := s.lines[s.y].c
	empty := cell{w: 1, pen: pen{bg: s.pen.bg}}
	moved := true
	switch final {
	case 'A', 'F':
		floor := 0
		if s.y >= s.top {
			floor = s.top
		}
		s.y = max(s.y-n, floor)
		if final == 'F' {
			s.x = 0
		}
	case 'B', 'e', 'E':
		ceil := s.rows - 1
		if s.y <= s.bot {
			ceil = s.bot
		}
		s.y = min(s.y+n, ceil)
		if final == 'E' {
			s.x = 0
		}
	case 'C', 'a':
		s.x = min(s.x+n, s.cols-1)
	case 'D':
		s.x = max(s.x-n, 0)
	case 'G', '`':
		s.x = min(n, s.cols) - 1
	case 'H', 'f':
		s.cup(n, max(arg(1), 1))
		s.lost = false
	case 'd':
		s.cup(n, s.x+1)
	case 'I':
		s.tab(n)
	case 'Z':
		s.tab(-n)
	case 'L':
		if s.y >= s.top && s.y <= s.bot {
			s.scroll(s.y, s.bot, -n)
			s.x = 0
		}
	case 'M':
		if s.y >= s.top && s.y <= s.bot {
			s.scroll(s.y, s.bot, n)
			s.x = 0
		}
	case '@':
		n = min(n, s.cols-s.x)
		copy(c[s.x+n:], c[s.x:s.cols-n])
		for i := s.x; i < s.x+n; i++ {
			c[i] = empty
		}
		s.heal(c)
	case 'P':
		n = min(n, s.cols-s.x)
		copy(c[s.x:], c[s.x+n:])
		for i := s.cols - n; i < s.cols; i++ {
			c[i] = empty
		}
		s.heal(c)
	case 'r':
		t, b := n, arg(1)
		if b == 0 || b > s.rows {
			b = s.rows
		}
		if t < b {
			s.top, s.bot = t-1, b-1
			s.cup(1, 1)
			s.lost = false
		}
	case 'u':
		if par != "" {
			return
		}
		s.restore()
		return
	default:
		moved = false
	}
	if moved {
		s.wrap = false
		return
	}

	switch final {
	case 'J':
		switch arg(0) {
		case 0:
			s.erase(s.y, s.x, s.cols)
			for _, l := range s.lines[s.y+1:] {
				s.wipe(l)
			}
		case 1:
			for _, l := range s.lines[:s.y] {
				s.wipe(l)
			}
			s.erase(s.y, 0, s.x+1)
		case 2:
			for _, l := range s.lines {
				s.wipe(l)
			}
		}
	case 'K':
		switch arg(0) {
		case 0:
			s.erase(s.y, s.x, s.cols)
		case 1:
			s.erase(s.y, 0, s.x+1)
		case 2:
			s.erase(s.y, 0, s.cols)
		}
	case 'X':
		s.erase(s.y, s.x, s.x+n)
	case 'S':
		s.scroll(s.top, s.bot, n)
	case 'T':
		if len(args) == 1 {
			s.scroll(s.top, s.bot, -n)
		}
	case 'b':
		for i := min(n, s.cols*s.rows); i > 0 && s.last != 0; i-- {
			s.put(s.last)
		}
	case 'g':
		switch arg(0) {
		case 0:
			s.tabs[s.x] = false
		case 3:
			clear(s.tabs)
		}
	case 'h', 'l':
		for i := range args {
			if arg(i) == 4 {
				s.insert = final == 'h'
			}
		}
	case 'm':
		s.sgr(args)
	case 's':
		if par == "" {
			s.save()
		}
	}
}

// cup moves to a row and column counted from 1.
func (s *screen) cup(row, col int) {
	y := row - 1
	if s.origin {
		y = min(s.top+y, s.bot)
	}
	s.y = min(max(y, 0), s.rows-1)
	s.x = min(max(col-1, 0), s.cols-1)
}

func (s *screen) mode(n int, on bool) {
	switch n {
	case 6:
		s.origin = on
		s.cup(1, 1)
		s.wrap, s.lost = false, false
	case 7:
		s.noWrap = !on
		s.wrap = s.wrap && on
	case 47:
		s.switchTo(on)
	case 1047:
		if !on && s.alt {
			s.wipeAll()
		}
		s.switchTo(on)
	case 1048:
		if on {
			s.save()
		} else {
			s.restore()
		}
	case 1049:
		if on {
			s.save()
			s.switchTo(true)
			s.wipeAll()
		} else {
			s.switchTo(false)
			s.restore()
		}
	case 2026:
		s.sync = on
	}
}

func (s *screen) switchTo(alt bool) {
	s.alt = alt
	s.lines = s.grid[s.gi()]
}

func (s *screen) sgr(args []string) {
	p := &s.pen
	for i := 0; i < len(args); i++ {
		sub := strings.Split(args[i], ":")
		n, _ := strconv.Atoi(sub[0])
		switch {
		case n == 0:
			*p = pen{}
		case n == 4:
			p.under = 1
			if len(sub) > 1 {
				u, _ := strconv.Atoi(sub[1])
				p.under = uint8(min(max(u, 0), 5))
			}
		case n == 21:
			p.under = 2
		case n == 24:
			p.under = 0
		case sgrSet[n] != 0:
			p.attr |= sgrSet[n]
		case sgrClear[n] != 0:
			p.attr &^= sgrClear[n]
		case n >= 30 && n <= 37:
			p.fg = colIndexed | color(n-30)
		case n >= 90 && n <= 97:
			p.fg = colIndexed | color(n-90+8)
		case n == 39:
			p.fg = 0
		case n >= 40 && n <= 47:
			p.bg = colIndexed | color(n-40)
		case n >= 100 && n <= 107:
			p.bg = colIndexed | color(n-100+8)
		case n == 49:
			p.bg = 0
		case n == 59:
			p.ul = 0
		case n == 38 || n == 48 || n == 58:
			var c color
			if len(sub) > 1 {
				c, _ = extColor(sub[1:], true)
			} else {
				var used int
				c, used = extColor(args[i+1:], false)
				i += used
			}
			switch {
			case c == 0:
			case n == 38:
				p.fg = c
			case n == 48:
				p.bg = c
			default:
				p.ul = c
			}
		}
	}
}

// extColor reads "5;n" or "2;r;g;b" (or their colon forms, which may carry
// a colour space before r).
func extColor(v []string, colon bool) (color, int) {
	num := func(i int) color {
		n, _ := strconv.Atoi(v[i])
		return color(n & 0xff)
	}
	switch {
	case len(v) >= 2 && v[0] == "5":
		return colIndexed | num(1), 2
	case len(v) >= 4 && v[0] == "2":
		i := 1
		if colon && len(v) >= 5 {
			i = 2
		}
		return colRGB | num(i)<<16 | num(i+1)<<8 | num(i+2), 4
	}
	return 0, 0
}

// put writes a character at the cursor.
func (s *screen) put(r rune) {
	if s.cs[s.gl] == '0' && r >= 0x60 && r <= 0x7e {
		r = decGraphics[r-0x60]
	}
	w := runeWidth(r)
	c := s.lines[s.y].c
	if w == 0 {
		if r < 0xa0 {
			return // a stray control character
		}
		x := s.x - 1
		if s.wrap {
			x = s.x
		}
		if x > 0 && c[x].w == 0 {
			x--
		}
		if x >= 0 && c[x].r != 0 && len(c[x].comb) < 16 {
			c[x].comb += string(r)
		}
		return
	}
	if w > s.cols {
		return
	}
	s.last = r
	if s.wrap || s.x+w > s.cols {
		if s.noWrap {
			s.x = min(s.x, s.cols-w)
		} else {
			s.x = 0
			s.index()
			c = s.lines[s.y].c
		}
		s.wrap = false
	}
	if s.insert {
		copy(c[s.x+w:], c[s.x:s.cols-w])
		s.heal(c)
	}
	// Writing over half of a wide character leaves the other half empty.
	if c[s.x].w == 0 && s.x > 0 {
		c[s.x-1] = cell{w: 1, pen: c[s.x-1].pen}
	}
	if e := s.x + w; e < s.cols && c[e].w == 0 {
		c[e] = cell{w: 1, pen: c[e].pen}
	}
	c[s.x] = cell{r: r, w: uint8(w), pen: s.pen}
	if w == 2 {
		c[s.x+1] = cell{w: 0, pen: s.pen}
	}
	s.x += w
	if s.x >= s.cols {
		s.x, s.wrap = s.cols-1, !s.noWrap
	}
}

// heal blanks halves of wide characters that lost their other half.
func (s *screen) heal(c []cell) {
	for i := range c {
		switch {
		case c[i].w == 2 && (i+1 >= len(c) || c[i+1].w != 0),
			c[i].w == 0 && (i == 0 || c[i-1].w != 2):
			c[i] = cell{w: 1, pen: c[i].pen}
		}
	}
}

func (s *screen) index() {
	if s.y == s.bot {
		s.scroll(s.top, s.bot, 1)
	} else if s.y < s.rows-1 {
		s.y++
	}
}

func (s *screen) rindex() {
	if s.y == s.top {
		s.scroll(s.top, s.bot, -1)
	} else if s.y > 0 {
		s.y--
	}
}

// scroll moves rows top..bot up by n (down if n is negative). The rows that
// come in are empty, and known to be.
func (s *screen) scroll(top, bot, n int) {
	reg := s.lines[top : bot+1]
	size := len(reg)
	n = min(max(n, -size), size)
	var fresh []*line
	if n > 0 {
		spare := append([]*line(nil), reg[:n]...)
		copy(reg, reg[n:])
		fresh = reg[size-n:]
		copy(fresh, spare)
	} else if n < 0 {
		spare := append([]*line(nil), reg[size+n:]...)
		copy(reg[-n:], reg[:size+n])
		fresh = reg[:-n]
		copy(fresh, spare)
	}
	for _, l := range fresh {
		s.wipe(l)
	}
}

// wipe empties a whole row, as erasing does: in the current background colour.
func (s *screen) wipe(l *line) {
	empty := cell{w: 1, pen: pen{bg: s.pen.bg}}
	for i := range l.c {
		l.c[i] = empty
	}
	l.known = true
}

func (s *screen) wipeAll() {
	for _, l := range s.lines {
		s.wipe(l)
	}
}

// erase empties columns [x0,x1) of a row.
func (s *screen) erase(y, x0, x1 int) {
	l := s.lines[y]
	x0, x1 = max(x0, 0), min(x1, s.cols)
	if x0 == 0 && x1 == s.cols {
		s.wipe(l)
		return
	}
	empty := cell{w: 1, pen: pen{bg: s.pen.bg}}
	for i := x0; i < x1; i++ {
		l.c[i] = empty
	}
	s.heal(l.c)
}

func (s *screen) tab(n int) {
	for ; n > 0 && s.x < s.cols-1; n-- {
		for s.x++; s.x < s.cols-1 && !s.tabs[s.x]; s.x++ {
		}
	}
	for ; n < 0 && s.x > 0; n++ {
		for s.x--; s.x > 0 && !s.tabs[s.x]; s.x-- {
		}
	}
}

func (s *screen) save() {
	s.saved[s.gi()] = savedCursor{s.x, s.y, s.pen, s.wrap, s.cs, s.gl, s.origin, true, true, s.lost}
}

func (s *screen) restore() {
	sv := &s.saved[s.gi()]
	sv.open = false
	if !sv.set { // nothing saved: home, with everything at its default
		s.x, s.y, s.wrap, s.lost = 0, 0, false, false
		s.pen, s.cs, s.gl, s.origin = pen{}, [2]byte{'B', 'B'}, 0, false
		return
	}
	s.x, s.y = min(sv.x, s.cols-1), min(sv.y, s.rows-1)
	s.pen, s.wrap, s.cs, s.gl, s.origin = sv.pen, sv.wrap, sv.cs, sv.gl, sv.origin
	s.lost = sv.stale
}

// reset is the terminal's full reset: an empty screen and default everything.
func (s *screen) reset() {
	cols, rows := s.cols, s.rows
	*s = screen{cs: [2]byte{'B', 'B'}}
	s.resize(cols, rows)
	for g := range s.grid {
		for _, l := range s.grid[g] {
			l.known = true
		}
		s.saved[g] = savedCursor{}
	}
	s.lost = false
}
