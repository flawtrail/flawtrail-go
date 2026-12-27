package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/testterm"
)

// Commands in a terminal, with the activity log of a real Flawtrail. See CONTRIBUTING.md.
func TestLiveRunInATerminal(t *testing.T) {
	address, token, code := os.Getenv("FLAWTRAIL_TEST_URL"), os.Getenv("FLAWTRAIL_TEST_TOKEN"), os.Getenv("FLAWTRAIL_TEST_ENGAGEMENT")
	if address == "" || token == "" || code == "" {
		t.Skip("FLAWTRAIL_TEST_URL, FLAWTRAIL_TEST_TOKEN and FLAWTRAIL_TEST_ENGAGEMENT aren't set")
	}
	for name, value := range map[string]string{"TEST_AS_TOOL": "1", "FLAWTRAIL_HOME": t.TempDir(), "FLAWTRAIL_URL": address, "FLAWTRAIL_TOKEN": token, "FLAWTRAIL_ENGAGEMENT": code} {
		t.Setenv(name, value)
	}
	last := func() flawtrail.LogEntry {
		t.Helper()
		out, err := exec.Command(os.Args[0], "log", "--limit", "1", "--json").Output()
		var list []flawtrail.LogEntry
		if err != nil || json.Unmarshal(out, &list) != nil || len(list) != 1 {
			t.Fatal(err, string(out))
		}
		return list[0]
	}
	for _, output := range []bool{false, true} {
		args := []string{"run", fmt.Sprintf("--output=%v", output), "--description", "Live test", "--"}
		term := testterm.Start(t, os.Args[0], append(args, os.Args[0], "helper", "show")...)
		if got := term.Wait(); got != 7 || !strings.Contains(term.Text(), "\x1b[31m") || !strings.Contains(term.Text(), "logged in") {
			t.Errorf("%d %q", got, term.Text())
		}
		if e := last(); e.Outcome != "Exit code 7" || strings.Contains(e.Output, "hunter2") || (e.Output != "") != output {
			t.Errorf("%+v", e)
		}
		term = testterm.Start(t, os.Args[0], append(args, os.Args[0], "helper", "wait")...)
		term.Until("ready")
		term.Type("\x03")
		if got := term.Wait(); got != 130 && got != endedByCtrlC {
			t.Error(got)
		}
		if e := last(); e.Outcome != "Stopped with Ctrl C" {
			t.Errorf("%+v", e)
		}
	}
}
