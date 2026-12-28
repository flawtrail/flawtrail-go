package cli

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
	"golang.org/x/term"

	"github.com/flawtrail/flawtrail-go/internal/fake"
	"github.com/flawtrail/flawtrail-go/internal/testterm"
)

// The test program is also the tool itself, and the commands that it runs.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "helper" {
		helper(os.Args[2])
		return
	}
	if os.Getenv("TEST_AS_TOOL") != "" {
		// Never the real password store.
		keyring.MockInitWithError(keyring.ErrUnsupportedPlatform)
		os.Exit(Main())
	}
	keyring.MockInit()
	os.Exit(m.Run())
}

func helper(what string) {
	switch what {
	case "show":
		width, _, _ := term.GetSize(int(os.Stdout.Fd()))
		fmt.Printf("terminal %v %v %v width %d\n", term.IsTerminal(int(os.Stdin.Fd())), term.IsTerminal(int(os.Stdout.Fd())), term.IsTerminal(int(os.Stderr.Fd())), width)
		fmt.Println("\x1b[31mred\x1b[0m Ærlig")
		fmt.Fprintln(os.Stderr, "to stderr password=hunter2")
		os.Exit(7)
	case "wait":
		fmt.Println("ready")
		time.Sleep(20 * time.Second)
	case "catch":
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt)
		fmt.Println("ready")
		<-c
		fmt.Println("caught")
		os.Exit(5)
	case "ask":
		fmt.Println("name?")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		fmt.Printf("hello %s!\n", strings.TrimSpace(line))
	case "much":
		for i := range 20_000 {
			fmt.Println("line", i)
		}
	}
}

// tool sets up the environment of the tool as another process, and returns its server.
func tool(t *testing.T) *fake.Server {
	t.Helper()
	s := fake.New()
	t.Cleanup(s.Close)
	t.Setenv("TEST_AS_TOOL", "1")
	t.Setenv("FLAWTRAIL_HOME", t.TempDir())
	t.Setenv("FLAWTRAIL_URL", s.URL)
	t.Setenv("FLAWTRAIL_TOKEN", fake.Token)
	t.Setenv("FLAWTRAIL_ENGAGEMENT", fake.Code)
	return s
}

func outcomeOf(t *testing.T, s *fake.Server) string {
	t.Helper()
	log := s.Log()
	if len(log) != 1 {
		t.Fatal(len(log), "entries")
	}
	if log[0]["endedAt"] == nil {
		t.Error("it has no end")
	}
	return fmt.Sprint(log[0]["outcome"])
}

func TestRunWithoutATerminal(t *testing.T) {
	for _, output := range []bool{false, true} {
		s := tool(t)
		args := []string{"run"}
		if output {
			args = append(args, "--output")
		}
		cmd := exec.Command(os.Args[0], append(args, os.Args[0], "helper", "show")...)
		var out, err bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &err
		_ = cmd.Run()
		if out.String() != "terminal false false false width 0\n\x1b[31mred\x1b[0m Ærlig\n" || !strings.HasPrefix(err.String(), "to stderr password=hunter2\nflawtrail: logged in PT-26-014: cli.test, with no target") || !strings.HasSuffix(err.String(), "Exit code 7. Entry cmlog1\n") || strings.Count(err.String(), "\n") != 2 {
			t.Errorf("%q %q", out.String(), err.String())
		}
		if cmd.ProcessState.ExitCode() != 7 || outcomeOf(t, s) != "Exit code 7" {
			t.Error(cmd.ProcessState, s.Log())
		}
		got, _ := s.Log()[0]["output"].(string)
		if output && (!strings.Contains(got, "red Ærlig") || !strings.Contains(got, "password=…") || strings.Contains(got, "hunter2")) || !output && got != "" {
			t.Errorf("%v: %q", output, got)
		}
	}
}

func TestRunSaysNothingWhenAsked(t *testing.T) {
	s := tool(t)
	out, _ := exec.Command(os.Args[0], "run", "-q", os.Args[0], "helper", "show").CombinedOutput()
	if strings.Contains(string(out), "flawtrail:") || outcomeOf(t, s) != "Exit code 7" {
		t.Errorf("%q", out)
	}
}

func TestRunForAFinding(t *testing.T) {
	s := tool(t)
	out, err := exec.Command(os.Args[0], "run", "--finding", "F-09", os.Args[0], "helper", "show").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "no finding F-09") || !strings.Contains(string(out), "Nothing was run") || strings.Contains(string(out), "red") {
		t.Errorf("%v %q", err, out)
	}
	_, _ = exec.Command(os.Args[0], "run", "--finding", "F-01", "--tag", "idor", "--description", "Orders of others", os.Args[0], "helper", "show").Output()
	if e := s.Log(); len(e) != 1 || e[0]["findingId"] != "cmfinding1" || e[0]["description"] != "Orders of others" {
		t.Error(e)
	}
}

func TestRunInATerminal(t *testing.T) {
	for _, output := range []bool{false, true} {
		t.Run(fmt.Sprint("output ", output), func(t *testing.T) {
			s := tool(t)
			args := []string{"run"}
			if output {
				args = append(args, "--output")
			}
			term := testterm.Start(t, os.Args[0], append(args, "--", os.Args[0], "helper", "show")...)
			code := term.Wait()
			shown := term.Text()
			for _, want := range []string{"terminal true true true width 100", "Ærlig", "to stderr password=hunter2", "logged in PT-26-014"} {
				if !strings.Contains(shown, want) {
					t.Errorf("no %q in %q", want, shown)
				}
			}
			if !strings.Contains(shown, "\x1b[31m") {
				t.Errorf("no colour in %q", shown)
			}
			if code != 7 || outcomeOf(t, s) != "Exit code 7" {
				t.Error(code, s.Log())
			}
			got, _ := s.Log()[0]["output"].(string)
			if output && (!strings.Contains(got, "red Ærlig\nto stderr password=…") || strings.Contains(got, "\x1b")) {
				t.Errorf("%q", got)
			}
		})
	}
}

func TestRunPassesOnWhatIsTyped(t *testing.T) {
	for _, output := range []bool{false, true} {
		t.Run(fmt.Sprint("output ", output), func(t *testing.T) {
			s := tool(t)
			args := []string{"run"}
			if output {
				args = append(args, "--output")
			}
			term := testterm.Start(t, os.Args[0], append(args, "--", os.Args[0], "helper", "ask")...)
			term.Until("name?")
			term.Type("Aisha\r")
			term.Until("hello Aisha!")
			if code := term.Wait(); code != 0 || outcomeOf(t, s) != "Exit code 0" {
				t.Error(code, s.Log())
			}
		})
	}
}

func TestRunCtrlC(t *testing.T) {
	for _, output := range []bool{false, true} {
		for _, what := range []string{"catch", "wait"} {
			t.Run(fmt.Sprint(what, " output ", output), func(t *testing.T) {
				s := tool(t)
				args := []string{"run"}
				if output {
					args = append(args, "--output")
				}
				term := testterm.Start(t, os.Args[0], append(args, "--", os.Args[0], "helper", what)...)
				term.Until("ready")
				term.Type("\x03")
				want, said := 5, "Exit code 5, after Ctrl C"
				if output && runtime.GOOS == "windows" {
					// It was typed in the console of the command, and we don't guess what it did with it.
					said = "Exit code 5"
				}
				if what == "wait" {
					want, said = 130, "Stopped with Ctrl C"
					if runtime.GOOS == "windows" {
						want = 0xC000013A
					}
				} else {
					term.Until("caught")
				}
				code := term.Wait()
				got := outcomeOf(t, s)
				if code != want || got != said {
					t.Errorf("%#x, not %#x: %s", code, want, got)
				}
			})
		}
	}
}

func TestRunLongOutput(t *testing.T) {
	s := tool(t)
	cmd := exec.Command(os.Args[0], "run", "--output", "--", os.Args[0], "helper", "much")
	out, err := cmd.Output()
	if err != nil || strings.Count(string(out), "\n") != 20_000 {
		t.Error(err, len(out))
	}
	got, _ := s.Log()[0]["output"].(string)
	if !strings.HasPrefix(got, "…\n") || !strings.HasSuffix(got, "line 19999") || units(got) > 10_000 || units(got) < 9000 {
		t.Errorf("%d: %q", units(got), got[:40])
	}
}

func TestRunThatCantStart(t *testing.T) {
	s := tool(t)
	for _, c := range []struct {
		args []string
		code int
		text string
	}{
		{[]string{"run", "--", "there-is-no-such-tool"}, exitNoCommand, "There is no command there-is-no-such-tool"},
		{[]string{"run"}, exitUsage, "Say which command to run"},
		{[]string{"run", "--server", "other", "--", os.Args[0], "helper", "show"}, exitSignIn, "Nothing was run"},
	} {
		cmd := exec.Command(os.Args[0], c.args...)
		out, _ := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != c.code || !strings.Contains(string(out), c.text) {
			t.Errorf("%v: %v %s", c.args, cmd.ProcessState, out)
		}
	}
	if len(s.Log()) != 0 {
		t.Error("something was logged")
	}
	// A pattern that is wrong would let something out.
	home := os.Getenv("FLAWTRAIL_HOME")
	if err := os.WriteFile(filepath.Join(home, "patterns.txt"), []byte("(kp_"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "run", "--", os.Args[0], "helper", "show")
	out, _ := cmd.CombinedOutput()
	if cmd.ProcessState.ExitCode() != exitUsage || strings.Contains(string(out), "red") {
		t.Errorf("%v %s", cmd.ProcessState, out)
	}
}

func TestRunWithoutANetwork(t *testing.T) {
	s := tool(t)
	s.Close()
	cmd := exec.Command(os.Args[0], "run", "--", os.Args[0], "helper", "show")
	var errText bytes.Buffer
	cmd.Stderr = &errText
	start := time.Now()
	out, _ := cmd.Output()
	if cmd.ProcessState.ExitCode() != 7 || !strings.Contains(string(out), "red") {
		t.Error(cmd.ProcessState, string(out))
	}
	if !strings.Contains(errText.String(), "kept on this computer, not sent yet") || !strings.Contains(errText.String(), "isn't encrypted") {
		t.Error(errText.String())
	}
	if d := time.Since(start); d > soon+2*time.Second {
		t.Error("it kept somebody waiting for", d)
	}
	files, _ := filepath.Glob(filepath.Join(os.Getenv("FLAWTRAIL_HOME"), "kept", "*.json"))
	if len(files) != 1 {
		t.Error(files)
	}
}
