//go:build unix

package cli

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Whoever reads leaves after a line. The command ends then, and is still logged.
func TestRunIntoHead(t *testing.T) {
	for _, output := range []string{"--output=false", "--output=true"} {
		s := tool(t)
		out, err := exec.Command("sh", "-c", `"$0" run "$1" -- yes | head -n 1`, os.Args[0], output).Output()
		if err != nil || string(out) != "y\n" {
			t.Error(string(out), err)
		}
		// The shell doesn't wait for the first in a pipe.
		for end := time.Now().Add(10 * time.Second); len(s.Log()) == 0 && time.Now().Before(end); {
			time.Sleep(20 * time.Millisecond)
		}
		if got := outcomeOf(t, s); !strings.Contains(got, "broken pipe") {
			t.Error(output, got)
		}
	}
}

// Told to end, it tells the command, and ends the same way.
func TestRunToldToEnd(t *testing.T) {
	tool(t)
	cmd := exec.Command(os.Args[0], "run", "--", os.Args[0], "helper", "wait")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Read(make([]byte, 6)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = cmd.Process.Signal(syscall.SIGTERM)
	_ = cmd.Wait()
	if w := cmd.ProcessState.Sys().(syscall.WaitStatus); !w.Signaled() || w.Signal() != syscall.SIGTERM || time.Since(start) > 5*time.Second {
		t.Error(cmd.ProcessState, time.Since(start))
	}
}
