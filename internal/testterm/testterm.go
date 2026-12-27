// Package testterm starts a program in a terminal, for tests.
package testterm

import (
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// Terminal has a program running in it.
type Terminal struct {
	t    *testing.T
	in   io.Writer
	wait func() int

	mu  sync.Mutex
	out strings.Builder
}

func (t *Terminal) read(r io.Reader) {
	b := make([]byte, 4096)
	for {
		n, err := r.Read(b)
		t.mu.Lock()
		t.out.Write(b[:n])
		t.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// Text is all that was shown, with what a terminal acts on.
func (t *Terminal) Text() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.out.String()
}

// Until waits until a text was shown.
func (t *Terminal) Until(text string) {
	t.t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if strings.Contains(t.Text(), text) {
			return
		}
	}
	t.t.Fatalf("%q never came: %q", text, t.Text())
}

// Type types something. \x03 is Ctrl C.
func (t *Terminal) Type(text string) {
	t.t.Helper()
	if _, err := io.WriteString(t.in, text); err != nil {
		t.t.Error(err)
	}
}

// Wait returns what the program ended with.
func (t *Terminal) Wait() int {
	t.t.Helper()
	done := make(chan int, 1)
	go func() { done <- t.wait() }()
	select {
	case code := <-done:
		return code
	case <-time.After(40 * time.Second):
		t.t.Fatalf("it doesn't end: %q", t.Text())
		return -1
	}
}
