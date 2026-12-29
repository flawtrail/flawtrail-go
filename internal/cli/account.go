package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
	"github.com/flawtrail/flawtrail-go/signin"
	"github.com/flawtrail/flawtrail-go/signin/keystore"
)

// appName is what the person reads before they press Allow.
const appName = "Flawtrail command line"

func (a *app) loginCommand() *cobra.Command {
	var noBrowser, direct, readOnly, plainFile bool
	var caFile string
	c := &cobra.Command{
		Use:   "login [address]",
		Short: "Sign in with your browser",
		Long: `Sign in with your browser. You press Allow there, and choose which engagements this
tool reaches and for how long.

What you send waits in triage, until a person has read it. With --direct the page also
offers Write in my name: then findings and notes are your own work at once.

The keys go into the password store of this computer. Without an address you sign in
again to the server you used last. Sign in to several, and choose with --server.

In CI, and in scripts that run without you, use the API key of an agent instead: see
flawtrail help environment.`,
		Example: `  flawtrail login https://pentest.example.com
  flawtrail login https://pentest.example.com --direct
  flawtrail login https://lab.example.com --server lab
  flawtrail login --no-browser`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.login(cmd.Context(), args, server{CAFile: caFile, PlainFile: plainFile}, cmd.Flags().Changed("ca-file"), cmd.Flags().Changed("plain-file"),
				signin.Config{App: appName, Direct: direct, ReadOnly: readOnly}, noBrowser)
		},
	}
	f := c.Flags()
	f.BoolVar(&noBrowser, "no-browser", false, "print the address to open, instead of opening it")
	f.BoolVar(&direct, "direct", false, "ask for Write in my name")
	f.BoolVar(&readOnly, "read-only", false, "ask for no more than reading")
	f.StringVar(&caFile, "ca-file", "", "certificate authorities to trust for this server too, as a PEM file")
	f.BoolVar(&plainFile, "plain-file", false, "keep the keys in a file that anybody who reads your files can use, for a computer without a password store")
	c.MarkFlagsMutuallyExclusive("direct", "read-only")
	return c
}

func (a *app) login(ctx context.Context, args []string, to server, caGiven, plainGiven bool, config signin.Config, noBrowser bool) error {
	known, err := a.settings()
	if err != nil {
		return err
	}
	name := strings.ToLower(a.server)
	if len(args) == 1 {
		if to.Address, err = web.Origin(args[0]); err != nil {
			return fail(exitUsage, "%v", err)
		}
		if name == "" {
			// The name it has, or that of the host.
			name = strings.SplitN(to.Address, "://", 2)[1]
			for n, s := range known.Servers {
				if s.Address == to.Address && (n == known.Default || known.Servers[name].Address != to.Address) {
					name = n
				}
			}
		}
	} else {
		if name == "" {
			name = known.Default
		}
		if name == "" {
			return fail(exitUsage, "say where: flawtrail login https://pentest.example.com, with the address of your Flawtrail")
		}
	}
	if !serverName.MatchString(name) {
		return fail(exitUsage, "%q can't be the name of a server: use letters, digits, dots and dashes", name)
	}
	before, had := known.Servers[name]
	switch {
	case len(args) == 0 && !had:
		return fail(exitUsage, "there is no server called %q here yet. Say its address too: flawtrail login --server %s https://pentest.example.com", name, name)
	case len(args) == 0:
		to.Address = before.Address
	case had && before.Address != to.Address:
		return fail(exitUsage, "%q is already the name of %s. Give this one another with --server", name, before.Address)
	}
	if had && !caGiven {
		to.CAFile = before.CAFile
	}
	if had && !plainGiven {
		to.PlainFile = before.PlainFile
	}
	if to.CAFile != "" {
		if to.CAFile, err = filepath.Abs(to.CAFile); err != nil {
			return err
		}
	}
	if config.RootCAs, err = a.authorities(to.CAFile); err != nil {
		return err
	}
	keys, err := a.store(name, to)
	if err != nil {
		return err
	}
	// Before the browser opens, so that nobody presses Allow for nothing.
	old, err := keys.Load()
	if errors.Is(err, keystore.ErrUnavailable) {
		p, _ := a.where()
		return fail(exitWrong, "%v. With --plain-file the keys go into %s instead, where whoever can read your files can use them. For a server or CI, use the API key of an agent: see flawtrail help environment", err, p.keys(name))
	}

	config.Address = to.Address
	config.Open = func(page string) error {
		if noBrowser {
			a.say("Open this address in your browser, and press Allow there:\n\n%s\n", page)
			return nil
		}
		a.say("Your browser opens. Press Allow there, and come back.\nIf nothing opens, open this address yourself:\n\n%s\n", page)
		if err := a.open(page); err != nil {
			a.say("The browser didn't open: %v", err)
		}
		return nil
	}
	if noBrowser && a.terminal[0] {
		a.say("If that browser is on another computer, it ends at an address with 127.0.0.1 that it can't open.\nCopy that address, paste it here, and press Enter.")
		config.Pasted = func(context.Context) (string, error) { return bufio.NewReader(a.in).ReadString('\n') }
	}
	fresh, err := signin.SignIn(ctx, config)
	if errors.Is(err, signin.ErrRefused) {
		return fail(exitNotAllowed, "you pressed Don't allow, so nothing was connected")
	}
	if err != nil {
		return err
	}
	unlock, err := keys.Lock(ctx)
	if err != nil {
		return err
	}
	if latest, err := keys.Load(); err == nil {
		old = latest
	}
	err = keys.Save(fresh)
	unlock()
	if err != nil {
		_ = signin.End(context.WithoutCancel(ctx), fresh, config.RootCAs)
		return fmt.Errorf("the keys couldn't be kept, so the connection was ended again: %w", err)
	}
	if err := a.change(ctx, func(s *settings) {
		s.Servers[name] = to
		s.Default = name
	}); err != nil {
		return err
	}
	if had && before.PlainFile != to.PlainFile {
		if other, err := a.store(name, before); err == nil {
			if left, err := other.Load(); err == nil {
				old = left
			}
			_ = other.Delete()
		}
	}
	if old != nil {
		// The connection from before is of no use to anybody now.
		_ = signin.End(ctx, old, config.RootCAs)
	}

	a.server = name
	s, err := a.connect()
	if err != nil {
		return err
	}
	me, err := s.client.Me(ctx)
	if err != nil {
		return err
	}
	return a.print(a.account(s, me, nil), func(w io.Writer) {
		who := me.Name
		if me.Connection != nil {
			who = me.Connection.Person.Name
		}
		fmt.Fprintf(w, "You are signed in to %s as %s.\n", to.Address, web.Plain(who))
		fmt.Fprintln(w, may(me))
		if config.Direct && !fresh.Can(signin.Direct) {
			fmt.Fprintln(w, "You didn't choose Write in my name in the browser.")
		}
		if f, err := a.folder(); err == nil && f == nil {
			fmt.Fprintln(w, "\nNext, in the folder you work in: flawtrail use PT-26-014, with the code of your engagement.")
		}
	})
}

// may says in words what a key may do.
func may(me *flawtrail.Me) string {
	switch {
	case me.Token.Scope == "read":
		return "This tool may read, and send nothing."
	case me.Connection != nil && me.Connection.Direct, me.Connection == nil && me.Kind == "human":
		return "This tool writes in your name: findings are your drafts, and notes are yours."
	}
	return "This tool may read and send. What it sends waits in triage, until a person has read it."
}

// rights are the names that Flawtrail has for what a key may do.
var rights = map[string]string{"findings": "Submit findings", "report": "Edit the report", "log": "Write to the activity log", "imports": "Import scans", "engagements": "Create engagements", "themes": "Make and edit report themes"}

// permissions are those of a key, for one that says. A Flawtrail up to 0.1.0-beta.14 doesn't.
func permissions(me *flawtrail.Me) string {
	names := make([]string, len(me.Token.May))
	for i, r := range me.Token.May {
		names[i] = first(rights[r], r)
	}
	return strings.Join(names, ", ")
}

type account struct {
	Server      string                 `json:"server,omitempty"`
	Address     string                 `json:"address"`
	Me          *flawtrail.Me          `json:"me"`
	Engagements []flawtrail.Engagement `json:"engagements"`
	Folder      *folder                `json:"folder"`
	// Engagement is the one that a command here is about. Null when none is chosen.
	Engagement *chosen `json:"engagement"`
	// EndsAt is when the connection ends by itself. Null when it never does, and for a token.
	EndsAt *time.Time `json:"endsAt"`
	// Kept is how many entries of the activity log wait to be sent.
	Kept int `json:"kept"`
}

// chosen is the engagement that commands are about, and who said so.
type chosen struct {
	// Code is how it was named when it is on no list.
	Code string `json:"code"`
	ID   string `json:"id,omitempty"`
	// From is --engagement, FLAWTRAIL_ENGAGEMENT or the path of a file.
	From string `json:"from"`
}

func (a *app) chosenEngagement(list []flawtrail.Engagement) *chosen {
	named, err := a.namedEngagement()
	if err != nil {
		return nil
	}
	out := &chosen{Code: first(named.code, named.ref), From: "--engagement"}
	if strings.TrimSpace(a.engagement) == "" {
		if out.From = "FLAWTRAIL_ENGAGEMENT"; strings.TrimSpace(a.env(out.From)) == "" {
			if f, err := a.folder(); err == nil && f != nil {
				out.From = f.path
			}
		}
	}
	for _, e := range list {
		if e.ID == named.ref || strings.EqualFold(e.Code, named.ref) {
			out.Code, out.ID = e.Code, e.ID
		}
	}
	return out
}

func (a *app) account(s *session, me *flawtrail.Me, list []flawtrail.Engagement) account {
	f, _ := a.folder()
	if list == nil {
		list = []flawtrail.Engagement{}
	}
	out := account{Server: s.name, Address: s.address, Me: me, Engagements: list, Folder: f, Engagement: a.chosenEngagement(list), Kept: a.keptFor(s.address)}
	if me.Connection != nil {
		out.EndsAt = me.Connection.EndsAt
	}
	return out
}

func (a *app) statusCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Who you are, where, and what you reach",
		Long: `Who you are, on which server, what you may do and reach, and which engagement a command here
is about. It ends with 3 when you aren't signed in.`,
		Example: `  flawtrail status
  flawtrail status --server lab`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := a.connect()
			if err != nil {
				return err
			}
			me, err := s.client.Me(cmd.Context())
			if err != nil {
				return err
			}
			list, err := s.client.Engagements(cmd.Context(), flawtrail.EngagementQuery{})
			if err != nil {
				return err
			}
			all := a.account(s, me, list)
			return a.print(all, func(w io.Writer) {
				who, ends := me.Name+", an agent", ""
				reaches := "the engagements that this agent is on"
				if me.Kind == "human" {
					who, reaches = me.Name+", with an API key", "the engagements that you can write in"
				}
				if me.Token.EngagementIDs != nil {
					reaches = "only the engagements that the key was made for"
				}
				if c := me.Connection; c != nil {
					who = c.Person.Name + ", with " + c.App
					ends = "when you end it, here or in Flawtrail under Your account, Connected apps"
					if all.EndsAt != nil {
						ends = moment(*all.EndsAt) + ", or when you end it"
					}
					reaches = "only what you chose when you pressed Allow"
					if c.Everywhere {
						reaches = "all engagements that you can write in"
					}
				}
				kept := ""
				if all.Kept > 0 {
					kept = count(all.Kept, "entry for the activity log waits", "entries for the activity log wait") + " to be sent: flawtrail sync"
				}
				here := "none yet. Choose one for this folder: flawtrail use PT-26-014"
				if c := all.Engagement; c != nil {
					here = c.Code + ", from " + c.From
					if c.ID == "" {
						here += ". It isn't among the open ones that you reach"
					}
				}
				where := s.address
				if s.name != "" && !strings.HasSuffix(s.address, "://"+s.name) {
					where += " (" + s.name + ")"
				}
				a.facts(w, "Server", where, "You are", who, "Allowed", may(me), "Permissions", permissions(me), "Reaches", reaches, "Ends", ends, "Engagement", here, "Waiting", kept)
				if len(list) > 0 {
					fmt.Fprintln(w)
					a.table(w, engagementTable(list))
				}
			})
		},
	}
}

func (a *app) logoutCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "End the connection, here and at the server",
		Long: `End the connection at the server, and forget its keys on this computer. Entries for the
activity log that wait to be sent stay, until you sign in again or run
flawtrail sync --discard.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			name, known, err := a.chosen()
			if err != nil {
				return err
			}
			if name == "" {
				return fail(exitUsage, "you use FLAWTRAIL_TOKEN, so there is nothing to sign out of. An administrator ends the key under Settings, Agents and API keys")
			}
			keys, err := a.store(name, known)
			if err != nil {
				return err
			}
			unlock, err := keys.Lock(cmd.Context())
			if err != nil {
				return err
			}
			defer unlock()
			k, err := keys.Load()
			if errors.Is(err, signin.ErrNoKeys) {
				return fail(exitSignIn, "you aren't signed in to %s", known.Address)
			}
			if errors.Is(err, keystore.ErrUnavailable) {
				return err
			}
			roots, caErr := a.authorities(known.CAFile)
			ended := caErr
			if k != nil && caErr == nil {
				ended = signin.End(cmd.Context(), k, roots)
			}
			if err := keys.Delete(); err != nil {
				return err
			}
			if k == nil || ended != nil {
				return fail(exitUnreachable, "the keys are gone from this computer, but %s couldn't be told. End the connection there too: Your account, Connected apps", known.Address)
			}
			return a.print(map[string]any{"server": name, "address": known.Address, "ended": true}, func(w io.Writer) {
				fmt.Fprintf(w, "You are signed out of %s. The keys work no more.\n", known.Address)
			})
		},
	}
}

// findingPage is where a person finds a finding in Flawtrail.
func findingPage(address, engagement, id string, state flawtrail.FindingState) string {
	path := []string{"engagements", engagement, "findings", id}
	if state == flawtrail.Triage {
		path = []string{"engagements", engagement, "triage"}
	}
	page, err := url.JoinPath(address, path...)
	if err != nil {
		return address
	}
	return page
}
