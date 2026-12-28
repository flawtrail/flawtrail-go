package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/capture"
	"github.com/flawtrail/flawtrail-go/internal/web"
	"github.com/flawtrail/flawtrail-go/secrets"
)

// long is after how much time a command that still runs is written in the log already.
const long = 5 * time.Second

func (e *entryFlags) add(c *cobra.Command, tool, target string) {
	f := c.Flags()
	f.StringVar(&e.tool, "tool", "", tool)
	f.StringVar(&e.target, "target", "", target)
	f.StringVar(&e.source, "source", "", "the address you test from, as the target sees it")
	f.StringVar(&e.account, "account", "", "the account you used there, without its password")
	f.StringVar(&e.description, "description", "", "what you did it for")
	f.StringArrayVar(&e.tags, "tag", nil, "a word to find it by; can be repeated")
	f.StringVar(&e.finding, "finding", "", "the finding it led to, such as F-03")
}

func (a *app) runCommand() *cobra.Command {
	var flags entryFlags
	var output, dryRun, quiet bool
	c := &cobra.Command{
		Use:   "run [flags] -- <command>",
		Short: "Run a command, and write it in the activity log",
		Long: `Run a command as if you had typed it, and write it in the activity log of the engagement:
when it started and ended, the tool, the command, the target when that is clear, and how
it ended. Colours, typing, Ctrl C and the exit code are those of the command.

Passwords and tokens are taken out of the command before anything is sent. See what goes
out with --dry-run, and what is recognised with flawtrail help secrets. No list knows them
all, so look once before you use a tool with a new kind of secret.

What the command writes isn't sent, unless you add --output: then its last 10,000 letters
are, also without what looks like a secret.

When the server can't be reached, the entry is kept on this computer, for your eyes only,
and sent later: see flawtrail sync.

Afterwards one line on the error output says what is in the log now, with the id of the
entry: see flawtrail log outcome. --quiet leaves it out, and with --json it is JSON. On
that output it isn't mixed with what the command writes.

Aliases, pipes and commands of your shell itself aren't programs, so start the shell for
them: flawtrail run -- sh -c "for h in a b; do nc -zv $h 443; done"`,
		Example: `  flawtrail run -- nmap -sV app.example
  flawtrail run --output --description "Known mistakes in the shop" -- nuclei -u https://app.example
  flawtrail run --dry-run -- curl -u admin:hunter2 https://app.example/admin
  flawtrail run --target "PAY database" --account svc_pay -- ./check.sh`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return errors.New("say which command to run, as in: flawtrail run -- nmap -sV app.example")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runTool(cmd.Context(), args, flags, output, dryRun, quiet)
		},
	}
	// What stands after the command belongs to that, also without the two dashes.
	c.Flags().SetInterspersed(false)
	flags.add(c, "the name of the tool, when it isn't clear from the command", "what it is about, when it isn't clear from the command")
	c.Flags().BoolVar(&output, "output", false, "also send the end of what the command writes")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be sent, and run nothing")
	c.Flags().BoolVarP(&quiet, "quiet", "q", false, "say nothing about the log, also when it doesn't work")
	return c
}

// tail keeps the end of what is written to it.
type tail struct {
	mu   sync.Mutex
	b    []byte
	most int
	cut  bool
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > 2*t.most {
		t.b = append(t.b[:0], t.b[len(t.b)-t.most:]...)
		t.cut = true
	}
	return len(p), nil
}

func (t *tail) text() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := strings.ToValidUTF8(string(t.b), "\ufffd")
	if t.cut {
		// Half a line could be half a secret, which no pattern knows.
		_, s, _ = strings.Cut(s, "\n")
	}
	return terminalText(s)
}

func (a *app) runTool(ctx context.Context, args []string, flags entryFlags, output, dryRun, quiet bool) error {
	// All that can be wrong with logging is found out before the command starts.
	finder, err := a.finder()
	if err != nil {
		return err
	}
	entry, hidden := a.entryOf(args, flags, finder)
	if dryRun {
		return a.dryRun(entry, hidden, finder, flags, output)
	}
	named, err := a.namedEngagement()
	if err != nil {
		return notRun(err)
	}
	// Somebody waits for the prompt: without a network it is kept soon.
	s, err := a.connect(flawtrail.WithRetries(1))
	if err != nil {
		return notRun(err)
	}
	if s.store != nil {
		if _, err := s.store.Load(); err != nil {
			return notRun(err)
		}
	}
	if flags.finding != "" {
		// One that isn't there would keep the entry out of the log for good.
		_, err := a.findingID(ctx, s, flags.finding, named)
		if err != nil && !later(err) {
			return notRun(err)
		}
	}
	path, err := exec.LookPath(args[0])
	if errors.Is(err, exec.ErrDot) {
		return fail(exitNoCommand, "%s is only in this folder. If you mean that one, write %s", args[0], "."+string(os.PathSeparator)+args[0])
	}
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			hint := ""
			if runtime.GOOS == "windows" {
				hint = `. A command of the shell itself runs as: flawtrail run -- cmd /c "dir", or powershell -Command "…"`
			}
			return fail(exitNoCommand, "there is no command %s%s", args[0], hint)
		}
		return fail(exitCantStart, "%s can't be started: %v", args[0], err)
	}

	// The terminal gives Ctrl C to the command too. We only have to outlive it. When we are
	// told to end, the command is told so too.
	surviveClosedOutput()
	signals, passed := make(chan os.Signal, 8), make(chan os.Signal, 8)
	signal.Notify(signals, endings...)
	ending := make(chan struct{})
	stopped := false
	var mu sync.Mutex
	go func() {
		for sig := range signals {
			mu.Lock()
			if sig == os.Interrupt {
				stopped = true
			} else {
				select {
				case <-ending:
				default:
					close(ending)
				}
			}
			mu.Unlock()
			select {
			case passed <- sig:
			default:
			}
		}
	}()

	command := &capture.Command{Path: path, Args: args, Stdin: a.files[0], Stdout: a.files[1], Stderr: a.files[2], Signals: passed}
	seen := &tail{most: 256 << 10}
	if output {
		command.Copy = seen
	}
	k := &kept{Address: s.address, Engagement: named.ref, ByID: named.id, Code: named.code, Finding: flags.finding, Entry: entry}
	k.Entry.Key = newKey()
	k.Entry.StartedAt = a.now().UTC()
	begun := a.announce(ctx, s, *k)
	end, err := capture.Run(command)
	began := begun()
	var notStarted *capture.NotStarted
	if errors.As(err, &notStarted) {
		return fail(exitCantStart, "%s can't be started: %v", args[0], notStarted.Err)
	}
	now := a.now().UTC()
	k.Entry.EndedAt = &now
	mu.Lock()
	k.Entry.Outcome = outcome(end, stopped, err)
	stopped = false
	mu.Unlock()
	if output {
		k.Entry.Output = seen.text()
	}
	clean(&k.Entry, finder)
	a.finishRun(ctx, s, k, began, quiet, ending)
	signal.Stop(signals)
	if end.Signal != nil {
		// End the same way, so that a script around us stops as it would have.
		dieOf(end.Signal)
	}
	if end.Code != 0 || err != nil {
		return silent(end.Code)
	}
	return nil
}

// endedByCtrlC is what Windows ends a program with that doesn't handle Ctrl C itself.
const endedByCtrlC = 0xC000013A

func notRun(err error) error {
	code, text := explain(err)
	return fail(code, "%s. Nothing was run", strings.TrimSuffix(text, "."))
}

func outcome(end capture.End, stopped bool, err error) string {
	switch {
	case err != nil:
		return "It isn't known how it ended"
	case end.Signal == os.Interrupt, end.Code == endedByCtrlC:
		return "Stopped with Ctrl C"
	case end.Signal != nil:
		return fmt.Sprintf("Ended by a signal: %s", end.Signal)
	case stopped:
		// It may have done something else with it, and ended much later.
		return fmt.Sprintf("Exit code %d, after Ctrl C", end.Code)
	}
	return fmt.Sprintf("Exit code %d", end.Code)
}

// announce writes the beginning in the log when the command takes long, so that the log knows
// what is going on now. What it returns waits for that, and says the id if it is in.
func (a *app) announce(ctx context.Context, s *session, k kept) func() string {
	over, done := make(chan struct{}), make(chan string, 1)
	go func() {
		select {
		case <-over:
			done <- ""
			return
		case <-time.After(long):
		}
		ctx, cancel := context.WithTimeout(ctx, soon)
		defer cancel()
		k.Entry.EndedAt = nil
		logged, err := a.send(ctx, s, &k)
		if err != nil || len(logged.IDs) != 1 {
			// It goes with the end, or is kept.
			done <- ""
			return
		}
		done <- logged.IDs[0]
	}()
	return func() string {
		close(over)
		return <-done
	}
}

// finishRun sends the entry, or keeps it. What goes wrong here never changes how the command ended.
func (a *app) finishRun(ctx context.Context, s *session, k *kept, began string, quiet bool, ending <-chan struct{}) {
	say := func(format string, args ...any) {
		if !quiet {
			a.say("flawtrail: "+format, args...)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, soon)
	defer cancel()
	// A second Ctrl C is for us. It isn't lost then either.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	go func() {
		select {
		case <-ending:
			cancel()
		case <-ctx.Done():
		}
	}()
	id, warnings, err := a.sendEnd(ctx, s, k, began)
	if err == nil {
		if a.json && !quiet {
			if warnings == nil {
				warnings = []string{}
			}
			_ = a.writeJSON(a.err, map[string]any{"logged": true, "id": id, "engagement": k.Engagement, "entry": k.Entry, "warnings": warnings})
			return
		}
		say("logged in %s: %s. %s. Entry %s", first(k.Code, "the activity log"), what(k.Entry), k.Entry.Outcome, id)
		for _, w := range warnings {
			say("%s", w)
		}
		// The way is open, so what waited goes too.
		if done, err := a.sync(ctx, s); done.Sent > 0 {
			say("%s from before sent too.", count(done.Sent, "entry", "entries"))
		} else if len(done.Refused) > 0 {
			say("%s from before can't be sent: see flawtrail sync.", count(len(done.Refused), "entry", "entries"))
		} else if err != nil && !later(err) {
			say("%v", err)
		}
		return
	}
	_, why := explain(err)
	if errors.Is(err, context.Canceled) {
		why = "you stopped before it was sent"
	}
	safe, keepErr := a.keep(context.WithoutCancel(ctx), k)
	if a.json && !quiet {
		_ = a.writeJSON(a.err, map[string]any{"logged": false, "kept": keepErr == nil, "engagement": k.Engagement, "entry": k.Entry, "message": why})
		return
	}
	why = strings.TrimSuffix(sentence(why), ".")
	switch {
	case keepErr != nil:
		say("not logged. %s. It couldn't be kept either: %v. Add it yourself with flawtrail log add.", why, keepErr)
	case later(err):
		say("kept on this computer, not sent yet. %s. It goes with the next entry, or with flawtrail sync.", why)
	default:
		say("kept on this computer, not sent. %s. Put that right, then run flawtrail sync.", why)
	}
	if keepErr == nil && !safe {
		say("it isn't encrypted, because the password store of this computer doesn't work.")
	}
}

// what is an entry in a few words: nmap, app.example.
func what(e flawtrail.NewLogEntry) string {
	if e.Target == "" {
		return e.Tool + ", with no target, because none is clear from the command (say it with --target)"
	}
	return e.Tool + ", " + shorten(e.Target, 100)
}

// sendEnd returns the id that the entry has in the log.
func (a *app) sendEnd(ctx context.Context, s *session, k *kept, began string) (string, []string, error) {
	if began != "" {
		engagement, err := s.engagementID(ctx, k.ref())
		if err != nil {
			return "", nil, err
		}
		done, err := s.client.FinishLog(ctx, engagement, began, endOfEntry(k.Entry))
		if err != nil {
			return "", nil, err
		}
		return began, done.Warnings, nil
	}
	done, err := a.send(ctx, s, k)
	if err != nil {
		return "", nil, err
	}
	id := ""
	if len(done.IDs) == 1 {
		id = done.IDs[0]
	}
	return id, done.Warnings, nil
}

// dryRun shows what would be sent.
func (a *app) dryRun(e flawtrail.NewLogEntry, hidden []string, f *secrets.Finder, flags entryFlags, output bool) error {
	engagement := ""
	if named, err := a.namedEngagement(); err == nil {
		engagement = first(named.code, named.ref)
	}
	server := ""
	if _, s, err := a.chosen(); err == nil {
		server = s.Address
	}
	v := map[string]any{"server": server, "engagement": engagement, "tool": e.Tool, "command": e.Command, "target": e.Target, "source": e.Source, "account": e.Account, "description": e.Description, "tags": e.Tags, "finding": flags.finding, "output": output, "hidden": hidden}
	return a.print(v, func(w io.Writer) {
		fmt.Fprintln(w, "This would be sent. Nothing was run, and nothing was sent.")
		fmt.Fprintln(w)
		sent := "not sent. Add --output to send the end of it"
		if output {
			sent = "its last 10,000 letters, without what looks like a secret"
		}
		a.facts(w, "Server", first(server, "none yet: run flawtrail login"), "Engagement", first(engagement, "none yet: run flawtrail use"), "Tool", e.Tool, "Command", e.Command, "Target", first(e.Target, "not clear. Say it with --target"),
			"Source", e.Source, "Account", e.Account, "Description", e.Description, "Tags", strings.Join(e.Tags, ", "), "Finding", flags.finding,
			"Also", "when it starts and ends, and its exit code", "Its output", sent)
		fmt.Fprintln(w)
		if len(hidden) == 0 {
			fmt.Fprintln(w, "Nothing in it looks like a secret. If there is one, add a pattern for it: see flawtrail help secrets.")
			return
		}
		fmt.Fprintf(w, "Hidden: %s.\n", web.Plain(strings.Join(hidden, ", ")))
		if f.Count() > 0 {
			fmt.Fprintf(w, "Your own patterns: %d.\n", f.Count())
		}
	})
}

func (a *app) secretsHelp() string {
	p, err := a.where()
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf(`What flawtrail run and flawtrail log add take out before anything is sent, and write as %s:

  %s

This finds what is common, not everything. See what goes out with --dry-run.

Add patterns of your own in this file, one regular expression on each line, in the syntax
of Go (https://pkg.go.dev/regexp/syntax). With a group in parentheses only that is taken
out, otherwise all that matches. Lines that start with # are skipped.

  %s

For example, for tokens that start with kp_ and the value of --pin:

  kp_[A-Za-z0-9]{20,}
  --pin[ =](\S+)`, secrets.Mark, strings.Join(secrets.Where(), "\n  "), p.patterns())
}
