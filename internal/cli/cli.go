// Package cli is the command line tool: flawtrail.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
	"github.com/flawtrail/flawtrail-go/signin"
)

// What the tool ends with, for scripts. They are part of what it promises: see help exit-codes.
const (
	exitWrong       = 1
	exitUsage       = 2
	exitSignIn      = 3
	exitNotAllowed  = 4
	exitNotFound    = 5
	exitUnreachable = 6
	exitLater       = 7
	exitMaybe       = 10
	exitNothing     = 11
	exitCantStart   = 126
	exitNoCommand   = 127
	exitStopped     = 130
)

const exitCodes = `What the tool ends with, for scripts:

  0    it worked; for log at: there is something in the log then; for scope: all of it is in
  1    something went wrong
  2    the command was written wrong, or something is missing in it
  3    you aren't signed in, or the token doesn't work
  4    you may not do that
  5    it doesn't exist, or is out of your reach
  6    the server can't be reached
  7    not now: too many calls, the engagement takes nothing any more, or somebody changed
       the theme
  10   log at: maybe, something started before and has no end in the log
       scope: an address is on neither list
  11   log at: nothing in the log then
       scope: an address is out of scope
  130  you stopped it with Ctrl C

flawtrail run ends with what the command ended with, whether logging worked or not.
When the command can't be started, it ends with 126, and with 127 when there is no
such command. Before the command starts it can also end with 1, 2 or 3: then nothing
was run.`

// app is one run of the tool.
type app struct {
	in       io.Reader
	out, err io.Writer
	// files are the real ones, for a command that run starts.
	files [3]*os.File
	// terminal is whether in, out and err are one.
	terminal [3]bool
	width    int
	colour   bool
	env      func(string) string
	dir      string
	now      func() time.Time
	open     func(address string) error

	json       bool
	server     string
	engagement string

	paths paths
	// options are for the client, in tests.
	options []flawtrail.Option
}

// Main runs the tool and returns what it ends with.
func Main() int {
	a := &app{in: os.Stdin, out: os.Stdout, err: os.Stderr, files: [3]*os.File{os.Stdin, os.Stdout, os.Stderr}, env: os.Getenv, now: time.Now, open: signin.OpenBrowser}
	for i, f := range a.files {
		a.terminal[i] = term.IsTerminal(int(f.Fd()))
	}
	if a.terminal[1] {
		a.width, _, _ = term.GetSize(int(os.Stdout.Fd()))
		a.colour = a.env("NO_COLOR") == "" && a.env("TERM") != "dumb" && canColour(os.Stdout)
	}
	a.dir, _ = os.Getwd()
	return a.run(context.Background(), os.Args[1:])
}

// failure is an error that says what to end with.
type failure struct {
	code int
	text string
}

func (f *failure) Error() string { return f.text }

func fail(code int, format string, args ...any) error {
	return &failure{code, fmt.Sprintf(format, args...)}
}

// silent ends with a code without saying anything: it was said already.
type silent int

func (silent) Error() string { return "" }

func (a *app) run(ctx context.Context, args []string) int {
	started := false
	root := a.root()
	root.SetArgs(args)
	root.SetIn(a.in)
	root.SetOut(a.out)
	root.SetErr(a.err)
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		started = true
		if cmd.Name() == "run" && cmd.Parent() == root {
			return nil
		}
		// The command that run starts gets Ctrl C itself. Everything else stops.
		stoppable, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		cobra.OnFinalize(stop)
		cmd.SetContext(stoppable)
		return nil
	}
	cmd, err := root.ExecuteContextC(ctx)
	if err == nil {
		return 0
	}
	var quiet silent
	if errors.As(err, &quiet) {
		return int(quiet)
	}
	code, text := explain(err)
	if !started {
		code, text = exitUsage, err.Error()+"\nSee "+cmd.CommandPath()+" --help"
	}
	if a.json {
		_ = a.writeJSON(a.err, map[string]any{"error": map[string]any{"message": text, "exitCode": code, "status": nilIfZero(flawtrail.StatusOf(err))}})
	} else {
		fmt.Fprintln(a.err, web.Plain(sentence(text)))
	}
	return code
}

func nilIfZero(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

// sentence makes an error what it is here: something said to a person.
func sentence(s string) string {
	s = strings.TrimPrefix(s, "flawtrail: ")
	if s == "" {
		return s
	}
	r := []rune(s)
	first := strings.Fields(s)[0]
	// "https://… can't be reached" and "findings.md isn't there" begin with a name.
	if !strings.ContainsAny(first, ":/.\\\"") {
		s = strings.ToUpper(string(r[0])) + string(r[1:])
	}
	if last := s[len(s)-1]; !strings.ContainsRune(".:!?\"", rune(last)) && !strings.HasSuffix(s, "--help") && !strings.Contains(s, "\n") {
		s += "."
	}
	return s
}

// explain says what to end with, and what to tell the person.
func explain(err error) (int, string) {
	var own *failure
	var lost *web.Unreachable
	switch {
	case errors.As(err, &own):
		return own.code, own.text
	case errors.Is(err, context.Canceled):
		return exitStopped, "Stopped"
	case errors.Is(err, signin.ErrNoKeys), errors.Is(err, signin.ErrEnded):
		return exitSignIn, err.Error() + ". Run: flawtrail login"
	case errors.As(err, &lost):
		return exitUnreachable, err.Error()
	case saidNo(err) != nil:
		no := saidNo(err)
		switch no.Status {
		case http.StatusUnauthorized:
			return exitSignIn, no.Message + " If you signed in, run: flawtrail login. If you use FLAWTRAIL_TOKEN, it needs a token that works"
		case http.StatusForbidden:
			return exitNotAllowed, no.Message
		case http.StatusNotFound:
			return exitNotFound, no.Message
		case http.StatusConflict:
			return exitLater, no.Message
		case http.StatusTooManyRequests:
			if no.RetryAfter > 0 {
				return exitLater, fmt.Sprintf("%s Try again in %s", no.Message, no.RetryAfter.Round(time.Second))
			}
			return exitLater, no.Message + " Wait a minute and try again"
		}
		if no.Status >= 500 {
			return exitWrong, fmt.Sprintf("The server had a problem (%d): %s. Try again, and if it stays, look in the server's log", no.Status, strings.TrimSuffix(no.Message, "."))
		}
		return exitWrong, no.Message
	}
	return exitWrong, err.Error()
}

// saidNo is what the server refused with, whether to a call or to renewing the keys.
func saidNo(err error) *flawtrail.Error {
	var no *flawtrail.Error
	if errors.As(err, &no) {
		return no
	}
	var keys *signin.Error
	if errors.As(err, &keys) {
		return &flawtrail.Error{Status: keys.Status, Message: keys.Message, RetryAfter: keys.RetryAfter}
	}
	return nil
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use:   "flawtrail",
		Short: "Work with Flawtrail, the pentest reporting platform, from a terminal",
		Long: `Work with Flawtrail, the pentest reporting platform, from a terminal: run your tools
with an activity log, submit findings and proof, and read what is there.

It talks only to the Flawtrail that you sign in to.`,
		Example: `  flawtrail login https://pentest.example.com
  flawtrail use PT-26-014
  flawtrail scope https://app.example
  flawtrail run -- nmap -sV app.example
  flawtrail new finding.md
  flawtrail theme pull "Kelpie Pay"`,
		Version:       version(),
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.SetVersionTemplate("flawtrail {{.Version}}\n")
	root.CompletionOptions.HiddenDefaultCmd = false
	flags := root.PersistentFlags()
	flags.BoolVar(&a.json, "json", false, "print JSON, for scripts")
	flags.StringVar(&a.server, "server", "", "which of your servers, by its name")
	flags.StringVarP(&a.engagement, "engagement", "e", "", "the engagement, by its code or id")
	root.AddGroup(&cobra.Group{ID: "account", Title: "Signing in:"}, &cobra.Group{ID: "work", Title: "Your engagement:"}, &cobra.Group{ID: "findings", Title: "Findings:"}, &cobra.Group{ID: "log", Title: "The activity log:"}, &cobra.Group{ID: "themes", Title: "What reports look like:"})
	add := func(group string, commands ...*cobra.Command) {
		for _, c := range commands {
			c.GroupID = group
			root.AddCommand(c)
		}
	}
	add("account", a.loginCommand(), a.logoutCommand(), a.statusCommand())
	add("work", a.engagementsCommand(), a.useCommand(), a.scopeCommand(), a.changesCommand(), a.leadsCommand(), a.noteCommand(), a.importCommand())
	add("findings", a.findingsCommand(), a.findingCommand(), a.newCommand(), a.editCommand(), a.evidenceCommand(), a.commentCommand(), a.inboxCommand())
	add("log", a.runCommand(), a.logCommand(), a.syncCommand())
	add("themes", a.themeCommand())
	root.AddCommand(
		topic("exit-codes", "What the tool ends with, for scripts", exitCodes),
		topic("environment", "Variables that the tool reads, such as in CI", environment),
		topic("files", "What is kept on this computer, and where", a.filesHelp()),
		topic("secrets", "What is taken out of a command before it is sent", a.secretsHelp()),
	)
	return root
}

// topic is something that only has help.
func topic(name, short, long string) *cobra.Command {
	return &cobra.Command{Use: name, Short: short, Long: long}
}

const environment = `Variables that the tool reads:

  FLAWTRAIL_URL         the address of your Flawtrail, such as https://pentest.example.com
  FLAWTRAIL_TOKEN       the API key of an agent, for CI and scripts. It needs FLAWTRAIL_URL
                        too, so that it can't go anywhere else
  FLAWTRAIL_SERVER      one of the servers you signed in to, by its name
  FLAWTRAIL_ENGAGEMENT  the engagement, by its code or id
  FLAWTRAIL_SOURCE      the address you test from, for the activity log
  FLAWTRAIL_CA_FILE     certificate authorities to trust too, as a PEM file
  FLAWTRAIL_HOME        a folder for all that the tool keeps, instead of the usual ones
  HTTPS_PROXY, NO_PROXY a proxy between you and the server
  VISUAL, EDITOR        what flawtrail new opens
  NO_COLOR              no colours

What you write in the command comes before a variable, and a variable before the
file .flawtrail in your folder.`

func version() string {
	v := flawtrail.Version
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return v
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 7 {
			v += " (" + s.Value[:7] + ")"
		}
	}
	return v
}

// print writes a result: as JSON, or the way write does it for a person.
func (a *app) print(v any, write func(w io.Writer)) error {
	if a.json {
		return a.writeJSON(a.out, v)
	}
	write(a.out)
	return nil
}

func (a *app) writeJSON(w io.Writer, v any) error {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		return err
	}
	// Letters that a terminal would act on stand only inside texts, where JSON can write them in another way.
	var safe strings.Builder
	for _, r := range b.String() {
		if web.Unprintable(r) {
			fmt.Fprintf(&safe, `\u%04x`, r)
		} else {
			safe.WriteRune(r)
		}
	}
	_, err := io.WriteString(w, safe.String())
	return err
}

// say tells the person something that isn't the result.
func (a *app) say(format string, args ...any) {
	fmt.Fprintln(a.err, web.Plain(fmt.Sprintf(format, args...)))
}
