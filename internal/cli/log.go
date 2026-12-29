package cli

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
)

func newKey() string { return "cli-" + rand.Text() }

func (a *app) logCommand() *cobra.Command {
	var search, from, to string
	var limit int
	c := &cobra.Command{
		Use:   "log",
		Short: "Read and search the activity log, or write in it",
		Long: `Read and search the activity log of the engagement: who did what, from where, against
what, and when. The newest come first. Times are those of this computer's clock.`,
		Example: `  flawtrail log
  flawtrail log --search nmap --from 2d
  flawtrail log --from "2027-02-09 08:00" --to "2027-02-09 16:00" --limit 0 --json
  flawtrail log at "2027-02-09 14:05" --around 15m
  flawtrail log add --tool "Burp Suite" --target https://app.example --description "Tried IDs of others"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			q := flawtrail.LogQuery{Search: search}
			for _, t := range []struct {
				text string
				to   *time.Time
				end  bool
			}{{from, &q.From, false}, {to, &q.To, true}} {
				if t.text == "" {
					continue
				}
				w, err := readTime(t.text, time.Local, a.now())
				if err != nil {
					return err
				}
				if *t.to = w.at; t.end && w.day {
					// Until a day is until its end.
					*t.to = w.at.In(time.Local).AddDate(0, 0, 1).Add(-time.Second)
				}
			}
			if limit < 0 {
				return fail(exitUsage, "--limit is how many entries to show, or 0 for all")
			}
			q.Limit = flawtrail.MaxLogEntries
			if limit > 0 {
				q.Limit = min(limit, q.Limit)
			}
			s, id, err := a.work(cmd.Context())
			if err != nil {
				return err
			}
			list := []flawtrail.LogEntry{}
			more := false
			for e, err := range s.client.Log(cmd.Context(), id, q) {
				if err != nil {
					return err
				}
				if limit > 0 && len(list) == limit {
					more = true
					break
				}
				list = append(list, e)
			}
			a.mentionKept(s)
			return a.print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "Nothing in the log.")
					return
				}
				a.table(w, logTable(list))
				if more {
					fmt.Fprintf(w, "\nThese are the newest %d. See more with --limit, or --limit 0 for all.\n", limit)
				}
			})
		},
	}
	c.Flags().StringVarP(&search, "search", "s", "", "only entries with this text in them")
	c.Flags().StringVar(&from, "from", "", "only what was going on after this time")
	c.Flags().StringVar(&to, "to", "", "only what was going on before this time")
	c.Flags().IntVar(&limit, "limit", 50, "how many entries, or 0 for all")
	c.AddCommand(a.logAddCommand(), a.logEndCommand(), a.logOutcomeCommand(), a.logLinkCommand(), a.logAtCommand())
	return c
}

// mentionKept says what the log doesn't know yet.
func (a *app) mentionKept(s *session) {
	if n := a.keptFor(s.address); n > 0 {
		a.say("%s on this computer, so not in the log yet: flawtrail sync", capital(count(n, "entry is still", "entries are still")))
	}
}

func logTable(list []flawtrail.LogEntry) *table {
	t := &table{heads: []string{"When", "Took", "Who", "Tool", "Target", "What", "Outcome"}, wide: 5}
	for _, e := range list {
		took := "no end"
		if e.EndedAt != nil {
			switch d := e.EndedAt.Sub(e.StartedAt); {
			case d == 0:
				took = ""
			case d < time.Second:
				took = "<1s"
			default:
				took = d.Round(time.Second).String()
			}
		}
		came := []string{}
		if e.Outcome != "" {
			came = append(came, shorten(e.Outcome, 40))
		}
		if e.Finding != nil {
			came = append(came, first(e.Finding.Ref, "a finding in triage"))
		}
		t.add(moment(e.StartedAt), took, e.Who, e.Tool, shorten(e.Target, 40), first(e.Command, e.Description), strings.Join(came, ", "))
	}
	return t
}

func (a *app) logAddCommand() *cobra.Command {
	var flags entryFlags
	var command, start, end, outcome string
	var running, dryRun bool
	c := &cobra.Command{
		Use:   "add",
		Short: "Write an entry in the activity log yourself",
		Long: `Write an entry in the activity log yourself, for what you did in another way than with
flawtrail run. Without --start it is now. Without --end it took no time; with --running it
has no end yet, until flawtrail log end.

Passwords and tokens are taken out, as flawtrail run does.`,
		Example: `  flawtrail log add --tool "Burp Suite" --target https://app.example --description "Tried IDs of others"
  flawtrail log add --tool Responder --source 10.0.4.7 --running
  flawtrail log add --tool Phishing --start "2027-02-09 08:00" --end "2027-02-09 09:30" --description "Mail to 12 people"`,
		Args: cobra.NoArgs,
	}
	flags.add(c, "what you used, or what kind of work it was", "what it was about")
	c.Flags().StringVar(&command, "command", "", "the command, if there was one")
	c.Flags().StringVar(&outcome, "outcome", "", "what came of it")
	c.Flags().StringVar(&start, "start", "", "when it started")
	c.Flags().StringVar(&end, "end", "", "when it ended")
	c.Flags().BoolVar(&running, "running", false, "it is still going on")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be sent, and send nothing")
	c.MarkFlagsMutuallyExclusive("end", "running")
	c.RunE = func(cmd *cobra.Command, _ []string) error {
		if flags.tool == "" {
			return fail(exitUsage, "say with --tool what you used, or what kind of work it was")
		}
		e := flawtrail.NewLogEntry{Key: newKey(), StartedAt: a.now().UTC(), Tool: flags.tool, Command: command, Target: flags.target, Source: a.source(flags.source), Account: flags.account, Description: flags.description, Outcome: outcome, Tags: flags.tags}
		if start != "" {
			w, err := readTime(start, time.Local, a.now())
			if err != nil {
				return err
			}
			e.StartedAt = w.at.UTC()
		}
		if !running {
			ended := e.StartedAt
			if end != "" {
				w, err := readTime(end, time.Local, a.now())
				if err != nil {
					return err
				}
				ended = w.at.UTC()
			}
			if ended.Before(e.StartedAt) {
				return fail(exitUsage, "it ends before it starts")
			}
			e.EndedAt = &ended
		}
		finder, err := a.finder()
		if err != nil {
			return err
		}
		hidden := clean(&e, finder)
		if dryRun {
			return a.writeJSON(a.out, map[string]any{"entry": e, "finding": flags.finding, "hidden": hidden})
		}
		named, err := a.namedEngagement()
		if err != nil {
			return err
		}
		s, err := a.connect(flawtrail.WithRetries(1))
		if err != nil {
			return err
		}
		k := &kept{Address: s.address, Engagement: named.ref, ByID: named.id, Code: named.code, Finding: flags.finding, Entry: e}
		done, err := a.send(cmd.Context(), s, k)
		if err != nil {
			if !later(err) {
				return err
			}
			safe, keepErr := a.keep(context.WithoutCancel(cmd.Context()), k)
			if keepErr != nil {
				return err
			}
			_, why := explain(err)
			a.say("Kept on this computer, not sent yet. %s It goes with the next entry, or with flawtrail sync.", sentence(why))
			if !safe {
				a.say("It isn't encrypted, because the password store of this computer doesn't work.")
			}
			return a.print(map[string]any{"kept": true, "entry": e}, func(io.Writer) {})
		}
		if len(hidden) > 0 {
			a.say("Hidden: %s.", strings.Join(hidden, ", "))
		}
		for _, w := range done.Warnings {
			a.say("%s", w)
		}
		if _, err := a.sync(cmd.Context(), s); err != nil {
			a.say("%v", err)
		}
		return a.print(done, func(w io.Writer) {
			fmt.Fprintf(w, "It is in the log.\n")
			if running {
				fmt.Fprintf(w, "When it has ended: flawtrail log end %s\n", web.Plain(done.IDs[0]))
			}
		})
	}
	return c
}

func (a *app) logEndCommand() *cobra.Command {
	var outcome, end, finding string
	c := &cobra.Command{
		Use:   "end <entry>",
		Short: "Say that something in the log has ended",
		Long: `Say that something in the log has ended, now or at the time you give. Only for your own
entries: last is your newest one without an end, and flawtrail log --json has the ids.`,
		Example: `  flawtrail log end last --outcome "Two hashes"
  flawtrail log end cmy5clg0u00am08ulyr5fbf9k --end 14:05 --finding F-03`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			at := a.now().UTC()
			if end != "" {
				w, err := readTime(end, time.Local, a.now())
				if err != nil {
					return err
				}
				at = w.at.UTC()
			}
			finder, err := a.finder()
			if err != nil {
				return err
			}
			e := flawtrail.NewLogEntry{Outcome: outcome}
			clean(&e, finder)
			return a.finish(cmd.Context(), args[0], finding, flawtrail.LogEnd{EndedAt: &at, Outcome: e.Outcome}, "It has an end in the log now.")
		},
	}
	c.Flags().StringVar(&outcome, "outcome", "", "what came of it")
	c.Flags().StringVar(&end, "end", "", "when it ended, if not now")
	c.Flags().StringVar(&finding, "finding", "", "the finding it led to, such as F-03")
	return c
}

func (a *app) logOutcomeCommand() *cobra.Command {
	var finding string
	c := &cobra.Command{
		Use:   "outcome <entry> <text>",
		Short: "Say what came of something in the log",
		Long: `Say what came of something in the log, for when that shows later than its end. It takes the
place of what was there, such as the exit code from flawtrail run. When it ended stays as it
was. Only for your own entries: last is your newest one, and flawtrail log --json has the ids.`,
		Example: `  flawtrail log outcome last "Only 22 and 443 are open"
  flawtrail log outcome cmy5clg0u00am08ulyr5fbf9k "Order 7 of another customer" --finding F-03`,
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			text, err := a.hide(strings.TrimSpace(strings.Join(args[1:], " ")))
			if err != nil {
				return err
			}
			if text == "" {
				return fail(exitUsage, "say what came of it, in quotes after the entry")
			}
			if n := units(text); n > flawtrail.MaxLogOutcome {
				return fail(exitUsage, "an outcome holds %d letters, and this has %d. Put the rest in flawtrail note", flawtrail.MaxLogOutcome, n)
			}
			return a.finish(cmd.Context(), args[0], finding, flawtrail.LogEnd{Outcome: text}, "It is in the log now.")
		},
	}
	c.Flags().StringVar(&finding, "finding", "", "the finding it led to, such as F-03")
	return c
}

func (a *app) logLinkCommand() *cobra.Command {
	var remove bool
	c := &cobra.Command{
		Use:   "link <entry> <finding>",
		Short: "Say which finding came of something in the log",
		Long: `Say which finding came of something in the log, for one that you made later. Only for your
own entries: last is your newest one, and flawtrail log --json has the ids.`,
		Example: `  flawtrail log link last F-03
  flawtrail log link cmy5clg0u00am08ulyr5fbf9k F-03
  flawtrail log link last --remove`,
		Args: func(_ *cobra.Command, args []string) error {
			if remove && len(args) == 1 || !remove && len(args) == 2 {
				return nil
			}
			return fail(exitUsage, "say which entry and which finding, such as flawtrail log link last F-03. With --remove, only the entry")
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if remove {
				return a.finish(cmd.Context(), args[0], "", flawtrail.LogEnd{NoFinding: true}, "It is linked to no finding now.")
			}
			return a.finish(cmd.Context(), args[0], args[1], flawtrail.LogEnd{}, "It is linked to "+args[1]+" now.")
		},
	}
	c.Flags().BoolVar(&remove, "remove", false, "take the link away")
	return c
}

// finish changes an entry of one's own, and says what it did.
func (a *app) finish(ctx context.Context, entry, finding string, end flawtrail.LogEnd, said string) error {
	s, engagement, err := a.work(ctx)
	if err != nil {
		return err
	}
	if finding != "" {
		if end.FindingID, err = a.findingID(ctx, s, finding, engagementRef{ref: engagement, id: true}); err != nil {
			return err
		}
	}
	if entry == "last" {
		if entry, err = newestOwn(ctx, s, engagement, end.EndedAt != nil); err != nil {
			return err
		}
	}
	done, err := s.client.FinishLog(ctx, engagement, entry, end)
	if err != nil {
		return err
	}
	return a.print(done, func(w io.Writer) { fmt.Fprintln(w, said) })
}

// newestOwn is the id of the newest entry that this tool may change.
func newestOwn(ctx context.Context, s *session, engagement string, open bool) (string, error) {
	for e, err := range s.client.Log(ctx, engagement, flawtrail.LogQuery{}) {
		if err != nil {
			return "", err
		}
		if e.Own && (!open || e.EndedAt == nil) {
			return e.ID, nil
		}
	}
	if open {
		return "", fail(exitNotFound, "nothing of yours in the log is without an end")
	}
	return "", fail(exitNotFound, "there is nothing of yours in the log")
}

// openFor is how long something without an end may still have been going on, as Flawtrail has it.
const openFor = 8 * time.Hour

// was is the answer to "was that us?".
type was struct {
	// Verdict is yes, working, maybe, other or nothing.
	Verdict string     `json:"verdict"`
	Title   string     `json:"title"`
	Text    string     `json:"text"`
	At      time.Time  `json:"at"`
	Again   *time.Time `json:"again,omitempty"`
	From    time.Time  `json:"from"`
	To      time.Time  `json:"to"`
	// Entries are about that time, and about the address if one was asked for.
	Entries []flawtrail.LogEntry `json:"entries"`
	// Others are from that time, but not about that address.
	Others []flawtrail.LogEntry `json:"others"`
	// Open started in the hours before, and have no end.
	Open []flawtrail.LogEntry `json:"open"`
}

// answer says what the log knows, in the words that Flawtrail uses and by its rules
// (packages/core/src/activity-log.ts), so that both say the same. It never says more than that.
func answer(list []flawtrail.LogEntry, at time.Time, around time.Duration, address string) was {
	w := was{At: at, From: at.Add(-around), To: at.Add(around), Entries: []flawtrail.LogEntry{}, Others: []flawtrail.LogEntry{}, Open: []flawtrail.LogEntry{}}
	asked, name := targetsIn(address), strings.ToLower(strings.TrimSpace(address))
	// Something that is no address, such as the name of a system, can be anywhere in it.
	anywhere := name != "" && !strings.ContainsAny(name, ".:/")
	about := func(e flawtrail.LogEntry) bool {
		if name == "" || isAbout(e.Target, asked) || isAbout(e.Source, asked) || isAbout(e.Command, asked) {
			return true
		}
		return anywhere && strings.Contains(strings.ToLower(strings.Join([]string{e.Target, e.Source, e.Command, e.Description}, "\n")), name)
	}
	for _, e := range list {
		started, ended := e.StartedAt, e.EndedAt
		switch {
		case started.After(w.To):
		case !started.Before(w.From) || (ended != nil && !ended.Before(w.From)):
			if about(e) {
				w.Entries = append(w.Entries, e)
			} else {
				w.Others = append(w.Others, e)
			}
		case ended == nil && !started.Before(w.From.Add(-openFor)):
			if about(e) {
				w.Open = append(w.Open, e)
			}
		}
	}
	entries := func(n int) string {
		if n == 1 {
			return "One entry"
		}
		return fmt.Sprintf("%d entries", n)
	}
	within := fmt.Sprintf("within %s of it", spell(around))
	const ask = "The log only has what somebody wrote down, so ask the team before you say no."
	during := len(w.Entries) + len(w.Others)
	switch {
	case name != "" && len(w.Entries) > 0:
		w.Verdict, w.Title, w.Text = "yes", "Yes, this looks like us", fmt.Sprintf("%s about that address %s.", entries(len(w.Entries)), within)
	case name == "" && during > 0:
		them := "them"
		if during == 1 {
			them = "it"
		}
		w.Verdict, w.Title, w.Text = "working", "We were working then", fmt.Sprintf("%s %s. Compare %s with what the customer saw.", entries(during), within, them)
	case len(w.Open) > 0:
		before, some, has, they := "Nothing starts or ends "+within, "something", "has", "It"
		if during > 0 {
			before = "Nothing about that address " + within
		}
		if len(w.Open) > 1 {
			some, has, they = fmt.Sprintf("%d things", len(w.Open)), "have", "They"
		}
		w.Verdict, w.Title, w.Text = "maybe", "Maybe", fmt.Sprintf("%s, but %s started in the 8 hours before and %s no end in the log. %s may still have been going on.", before, some, has, they)
	case during > 0:
		w.Verdict, w.Title, w.Text = "other", "We were working then, but not on that address", fmt.Sprintf("%s %s, none about that address. %s", entries(during), within, ask)
	default:
		w.Verdict, w.Title, w.Text = "nothing", "Nothing in the log then", fmt.Sprintf("Nobody logged anything %s. %s", within, ask)
	}
	return w
}

func spell(d time.Duration) string {
	switch {
	case d == time.Minute:
		return "a minute"
	case d == time.Hour:
		return "an hour"
	case d%time.Hour == 0:
		return fmt.Sprintf("%d hours", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%d minutes", d/time.Minute)
	}
	return d.String()
}

func (a *app) logAtCommand() *cobra.Command {
	var around time.Duration
	var about, zone string
	c := &cobra.Command{
		Use:   "at <time>",
		Short: "Was that us? What the log has about a moment",
		Long: `Was that us? Say when a customer saw something, and with --target what it was about, and
this says what the activity log has around that time.

Nothing in the log doesn't mean that it wasn't you: it only has what somebody wrote down.

It ends with 0 when there is something in the log, 10 for maybe, and 11 for nothing.`,
		Example: `  flawtrail log at "2027-02-09 14:05" --around 15m
  flawtrail log at 14:05 --target 10.0.4.12
  flawtrail log at "2027-02-09 14:05" --zone Europe/Oslo --target app.example`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if around <= 0 || around > 24*time.Hour {
				return fail(exitUsage, "--around is a time such as 15m or 2h, and at most 24h")
			}
			clock := time.Local
			if zone != "" {
				var err error
				if clock, err = time.LoadLocation(zone); err != nil || zone == "Local" {
					return fail(exitUsage, "%q isn't a time zone: write one such as Europe/Oslo or UTC", zone)
				}
			}
			when, err := readTime(strings.Join(args, " "), clock, a.now())
			if err != nil {
				return err
			}
			// Just after midnight 23:58 is meant to be yesterday, and "nothing" would be the wrong answer.
			if when.at.Add(-around).After(a.now()) {
				return fail(exitUsage, "%s is still to come. Write the day too, such as %q", when.at.In(clock).Format("2006-01-02 15:04"), when.at.In(clock).AddDate(0, 0, -1).Format("2006-01-02 15:04"))
			}
			s, id, err := a.work(cmd.Context())
			if err != nil {
				return err
			}
			var list []flawtrail.LogEntry
			for e, err := range s.client.Log(cmd.Context(), id, flawtrail.LogQuery{From: when.at.Add(-around - openFor), To: when.at.Add(around), Limit: flawtrail.MaxLogEntries}) {
				if err != nil {
					return err
				}
				list = append(list, e)
			}
			w := answer(list, when.at, around, about)
			if !when.again.IsZero() {
				w.Again = &when.again
				a.say("The clocks showed that time twice that night. This is about the first. For the second, write %s", when.again.Format(time.RFC3339))
			}
			a.mentionKept(s)
			if err := a.print(w, func(out io.Writer) {
				fmt.Fprintf(out, "%s\n%s\n", a.paint(bold, w.Title), w.Text)
				for _, part := range []struct {
					title string
					list  []flawtrail.LogEntry
				}{{"", w.Entries}, {"Without an end in the log", w.Open}, {"About something else", w.Others}} {
					if len(part.list) == 0 {
						continue
					}
					fmt.Fprintln(out)
					if part.title != "" {
						fmt.Fprintf(out, "%s\n", a.paint(bold, part.title))
					}
					a.table(out, logTable(part.list))
				}
			}); err != nil {
				return err
			}
			switch w.Verdict {
			case "maybe":
				return silent(exitMaybe)
			case "other", "nothing":
				return silent(exitNothing)
			}
			return nil
		},
	}
	c.Flags().DurationVar(&around, "around", 15*time.Minute, "how far around that time to look")
	c.Flags().StringVar(&about, "target", "", "the address that the customer saw it on or saw it come from, or the name of a system")
	c.Flags().StringVar(&zone, "zone", "", "the time zone of the time you give, such as Europe/Oslo; without it, this computer's")
	return c
}
