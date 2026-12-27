//go:build unix

package testterm

import (
	"os/exec"
	"syscall"
	"testing"

	"github.com/creack/pty"
)

// Start runs a program in a terminal of 100 by 30.
func Start(t *testing.T, path string, args ...string) *Terminal {
	t.Helper()
	cmd := exec.Command(path, args...)
	master, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	out := &Terminal{t: t, in: master}
	read := make(chan struct{})
	go func() { out.read(master); close(read) }()
	out.wait = func() int {
		_ = cmd.Wait()
		<-read
		if w, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && w.Signaled() {
			return 128 + int(w.Signal())
		}
		return cmd.ProcessState.ExitCode()
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = master.Close() })
	return out
}
