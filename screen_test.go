package main

import (
	"math/rand"
	"strings"
	"testing"
)

// row returns the text of row y, with empty cells as spaces.
func (s *screen) row(y int) string {
	var b strings.Builder
	for _, c := range s.lines[y].c {
		switch {
		case c.w == 0:
		case c.r == 0:
			b.WriteByte(' ')
		default:
			b.WriteRune(c.r)
			b.WriteString(c.comb)
		}
	}
	return strings.TrimRight(b.String(), " ")
}

func feed(cols, rows int, in string) *screen {
	s := newScreen(cols, rows)
	s.locate(0, 0, true)
	s.feed([]byte(in))
	return s
}

func wantRows(t *testing.T, s *screen, want ...string) {
	t.Helper()
	for y, w := range want {
		if got := s.row(y); got != w {
			t.Errorf("row %d: got %q, want %q", y, got, w)
		}
	}
}

func wantCursor(t *testing.T, s *screen, x, y int) {
	t.Helper()
	if s.x != x || s.y != y {
		t.Errorf("cursor at %d,%d, want %d,%d", s.x, s.y, x, y)
	}
}

func TestWrapAndScroll(t *testing.T) {
	s := feed(10, 3, "abcdefghijKL\r\nxyz\r\n123")
	wantRows(t, s, "KL", "xyz", "123")
	wantCursor(t, s, 3, 2)

	// A full line leaves the wrap pending: the newline after it is one line, not two.
	s = feed(10, 3, "abcdefghij\r\nx")
	wantRows(t, s, "abcdefghij", "x", "")
	wantCursor(t, s, 1, 1)

	// Split across calls, in the middle of a character and of a sequence.
	s = newScreen(10, 3)
	s.locate(0, 0, true)
	for _, part := range []string{"a\xe4", "\xb8\x96b\x1b", "[2", ";3Hz"} {
		s.feed([]byte(part))
	}
	wantRows(t, s, "a世b", "  z")
}

func TestWideCharacters(t *testing.T) {
	s := feed(10, 2, "世界!")
	wantRows(t, s, "世界!")
	wantCursor(t, s, 5, 0)

	s.feed([]byte("\x1b[1;2Hx")) // onto the right half of 世
	wantRows(t, s, " x界!")

	s = feed(5, 2, "abcd世") // no room in the last column: wraps whole
	wantRows(t, s, "abcd", "世")

	s = feed(10, 1, "éx") // combining accent stays with its letter
	wantRows(t, s, "éx")
	wantCursor(t, s, 2, 0)
}

func TestPen(t *testing.T) {
	s := feed(10, 1, "\x1b[1;38;5;196;48;2;1;2;3;4:3mX\x1b[0;7;93mY\x1b[mZ")
	for i, want := range []string{
		"\x1b[0;1;4:3;38;5;196;48;2;1;2;3m",
		"\x1b[0;7;93m",
		"\x1b[0m",
	} {
		if got := s.lines[0].c[i].pen.seq(); got != want {
			t.Errorf("cell %d: got %q, want %q", i, got, want)
		}
	}
}

func TestErasingAndEditing(t *testing.T) {
	s := feed(10, 4, "0123456789\r\nabcdefghij\r\nABCDEFGHIJ\r\nklmnopqrs")
	s.feed([]byte("\x1b[2;4H\x1b[K"))  // erase to end of line
	s.feed([]byte("\x1b[1;4H\x1b[2P")) // delete two characters
	s.feed([]byte("\x1b[3;2H\x1b[3@")) // insert three blanks
	s.feed([]byte("\x1b[4;1H\x1b[1K")) // erase to start of line
	wantRows(t, s, "01256789", "abc", "A   BCDEFG", " lmnopqrs")

	s.feed([]byte("\x1b[2;1H\x1b[L")) // insert a line
	wantRows(t, s, "01256789", "", "abc", "A   BCDEFG")
	s.feed([]byte("\x1b[1;1H\x1b[2M")) // delete two
	wantRows(t, s, "abc", "A   BCDEFG", "", "")
	s.feed([]byte("\x1b[2J"))
	wantRows(t, s, "", "", "", "")
}

func TestScrollRegion(t *testing.T) {
	s := feed(5, 4, "top\r\na\r\nb\r\nbot")
	s.feed([]byte("\x1b[2;3r\x1b[3;1H\nc")) // newline at the bottom of the region
	wantRows(t, s, "top", "b", "c", "bot")
	s.feed([]byte("\x1b[2;1H\x1bMd")) // reverse index at its top
	wantRows(t, s, "top", "d", "b", "bot")
}

func TestAlternateScreen(t *testing.T) {
	s := feed(10, 3, "shell\r\n$ vi")
	s.feed([]byte("\x1b[?1049h\x1b[H\x1b[2Jeditor\x1b[3;1H~"))
	wantRows(t, s, "editor", "", "~")
	s.feed([]byte("\x1b[?1049l"))
	wantRows(t, s, "shell", "$ vi", "")
	wantCursor(t, s, 4, 1)
}

func TestLineDrawing(t *testing.T) {
	s := feed(10, 1, "\x1b(0lqk\x1b(Blqk")
	wantRows(t, s, "┌─┐lqk")
}

func TestKnownRows(t *testing.T) {
	s := newScreen(10, 6)
	if !s.lost || s.spot(1) != -1 {
		t.Fatal("a new screen has nothing known")
	}
	// The session starts on row 3: that row and those below are empty.
	s.locate(0, 3, true)
	for h, want := range map[int]int{2: 4, 3: 3, 4: -1} {
		if got := s.spot(h); got != want {
			t.Errorf("spot(%d) = %d, want %d", h, got, want)
		}
	}
	// Output scrolls the old rows away.
	s.feed([]byte("a\r\nb\r\nc\r\nd\r\ne\r\nf"))
	if got := s.spot(4); got != 0 {
		t.Errorf("after scrolling: spot(4) = %d, want 0", got)
	}
	// A new window size: all bets are off, until the cursor is found again
	// and the rows have been redrawn.
	s.resize(12, 6)
	if !s.lost || s.spot(1) != -1 {
		t.Error("nothing should be known after a resize")
	}
	s.locate(0, 5, false)
	s.feed([]byte("\x1b[H\x1b[2J"))
	if got := s.spot(4); got != 1 {
		t.Errorf("after a clear: spot(4) = %d, want 1 (below the cursor)", got)
	}
}

func TestPaint(t *testing.T) {
	s := feed(10, 2, "ab\x1b[31mc\x1b[m\r\n0123456789")
	if got, want := s.paint(0, 0, 10), "\x1b[1;1H\x1b[0mab\x1b[0;31mc\x1b[0m\x1b[K"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := s.paint(1, 3, 6), "\x1b[2;4H\x1b[0m345"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	s = feed(10, 1, "a世界b")
	// The edge cuts through 世: all of it is repainted.
	if got, want := s.paint(0, 2, 4), "\x1b[1;2H\x1b[0m世\x1b[4G界\x1b[6G"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestResave(t *testing.T) {
	s := feed(20, 5, "abc")
	if got := s.resave(); got != "\x1b7" {
		t.Errorf("nothing pending: got %q", got)
	}
	// The command saved its cursor and has not come back for it yet.
	s = feed(20, 5, "abc\x1b7\r\n\x1b[32mdefgh")
	if got, want := s.resave(), "\x1b[1;4H\x1b[0m\x1b7\x1b[2;6H\x1b[0;32m"; got != want {
		t.Errorf("pending save: got %q, want %q", got, want)
	}
	s.feed([]byte("\x1b8"))
	wantCursor(t, s, 3, 0)
}

// Whatever a command prints, the model must take it.
func TestGarbage(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	alphabet := []byte("\x1b\x1b\x1b[[[]()#?;:0123456789ABCDEFGHJKLMPSTXZ@`abdefghlmnrsu78cDEM\r\n\t\b\x0e\x0f\x18 !$pq\x07\\\xe4\xb8\x96\xcc\x81x")
	for _, size := range [][2]int{{1, 1}, {2, 2}, {7, 3}, {80, 24}} {
		s := newScreen(size[0], size[1])
		buf := make([]byte, 64)
		for i := 0; i < 20000; i++ {
			for j := range buf {
				buf[j] = alphabet[rnd.Intn(len(alphabet))]
			}
			s.feed(buf)
			if i%500 == 0 {
				s.resize(1+rnd.Intn(40), 1+rnd.Intn(12))
				s.locate(rnd.Intn(50), rnd.Intn(20), false)
			}
			for y := 0; y < s.rows; y++ {
				_ = s.paint(y, rnd.Intn(s.cols), s.cols)
			}
			_, _ = s.spot(1+rnd.Intn(4)), s.resave()
		}
	}
}
