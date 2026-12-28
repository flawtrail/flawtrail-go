package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/lockfile"
	"github.com/flawtrail/flawtrail-go/internal/web"
	"github.com/flawtrail/flawtrail-go/signin/keystore"
)

// seen is how far somebody has read the changes of an engagement.
type seen struct {
	// Next is where to read on, as the server said it.
	Next string    `json:"next"`
	At   time.Time `json:"at"`
}

// seenFor is how long that is remembered.
const seenFor = 90 * 24 * time.Hour

func (p paths) seen() string { return filepath.Join(p.state, "seen.json") }

func (a *app) readSeen() (map[string]seen, error) {
	p, err := a.where()
	if err != nil {
		return nil, err
	}
	all := map[string]seen{}
	b, err := os.ReadFile(p.seen())
	if errors.Is(err, fs.ErrNotExist) {
		return all, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(b, &all) != nil {
		// It only says where to read on.
		return map[string]seen{}, nil
	}
	return all, nil
}

func (a *app) writeSeen(ctx context.Context, key string, now seen) error {
	p, err := a.where()
	if err != nil {
		return err
	}
	unlock, err := lockfile.Lock(ctx, p.lock("seen"))
	if err != nil {
		return err
	}
	defer unlock()
	all, err := a.readSeen()
	if err != nil {
		return err
	}
	maps.DeleteFunc(all, func(_ string, s seen) bool { return now.At.Sub(s.At) > seenFor })
	all[key] = now
	b, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	return keystore.WriteFile(p.seen(), append(b, '\n'))
}

// seenKey is for one engagement and whoever reads it. It says nothing about either.
func (a *app) seenKey(s *session, engagement string) string {
	who := s.name
	if who == "" {
		who = a.env("FLAWTRAIL_TOKEN")
	}
	sum := sha256.Sum256([]byte(s.address + "\x00" + engagement + "\x00" + who))
	return hex.EncodeToString(sum[:12])
}

func (a *app) changesCommand() *cobra.Command {
	var since, finding string
	var own bool
	var limit int
	c := &cobra.Command{
		Use:   "changes",
		Short: "What others did since you last looked",
		Long: `What others did since you last looked here: findings and comments, what triage decided about
yours, leads, and the scope. The oldest come first. The first time it is the last week.

With --since or --finding you look back, and where you were stays as it was.`,
		Example: `  flawtrail changes
  flawtrail changes --since 2h
  flawtrail changes --finding F-03 --own --json`,
		Args: cobra.NoArgs,
	}
	c.Flags().StringVar(&since, "since", "", "from this time on")
	c.Flags().StringVar(&finding, "finding", "", "only what happened to this finding, such as F-03")
	c.Flags().BoolVar(&own, "own", false, "also what you did yourself")
	c.Flags().IntVar(&limit, "limit", flawtrail.MaxChanges, "how many changes, or 0 for all")
	c.RunE = func(cmd *cobra.Command, _ []string) error {
		if limit < 0 {
			return fail(exitUsage, "--limit is how many changes to show, or 0 for all")
		}
		q := flawtrail.ChangeQuery{IncludeOwn: own}
		title := "In the last week"
		if since != "" {
			from, err := readTime(since, time.Local, a.now())
			if err != nil {
				return err
			}
			q.Since, title = from.at.UTC().Format(time.RFC3339), "Since "+moment(from.at)
		}
		var s *session
		var read func() (*flawtrail.Changes, error)
		key := ""
		if finding != "" {
			var err error
			if s, err = a.connect(); err != nil {
				return err
			}
			id, err := a.findingID(cmd.Context(), s, finding, engagementRef{})
			if err != nil {
				return err
			}
			read = func() (*flawtrail.Changes, error) { return s.client.FindingChanges(cmd.Context(), id, q) }
		} else {
			var id string
			var err error
			if s, id, err = a.work(cmd.Context()); err != nil {
				return err
			}
			if since == "" {
				key = a.seenKey(s, id)
				all, err := a.readSeen()
				if err != nil {
					return err
				}
				if last, ok := all[key]; ok && a.now().Sub(last.At) < seenFor {
					q.Since, title = last.Next, "Since you last looked, "+moment(last.At)
				}
			}
			read = func() (*flawtrail.Changes, error) { return s.client.Changes(cmd.Context(), id, q) }
		}
		out := &flawtrail.Changes{Changes: []flawtrail.Change{}, More: true}
		for out.More && (limit == 0 || len(out.Changes) < limit) {
			q.Limit = flawtrail.MaxChanges
			if limit > 0 {
				q.Limit = min(limit-len(out.Changes), q.Limit)
			}
			page, err := read()
			if err != nil {
				return err
			}
			out.Changes = append(out.Changes, page.Changes...)
			out.More, out.Next, q.Since = page.More, page.Next, page.Next
		}
		if err := a.print(out, func(w io.Writer) { a.changes(w, title, out, key != "") }); err != nil {
			return err
		}
		if key != "" {
			if err := a.writeSeen(cmd.Context(), key, seen{Next: out.Next, At: a.now().UTC()}); err != nil {
				a.say("It couldn't be written down how far you read, so the same comes again: %v", err)
			}
		}
		return nil
	}
	return c
}

func (a *app) changes(w io.Writer, title string, all *flawtrail.Changes, goesOn bool) {
	if len(all.Changes) == 0 {
		fmt.Fprintf(w, "%s: nothing.\n", title)
		return
	}
	fmt.Fprintf(w, "%s:\n\n", title)
	scope := false
	for _, c := range all.Changes {
		who := "Flawtrail"
		if c.By != nil {
			who = c.By.Name
		}
		about := ""
		if c.Finding != nil {
			about = ", " + first(c.Finding.Ref, c.Finding.ID) + " " + c.Finding.Title
		}
		line := strings.Join(strings.Fields(who+": "+words(c.Action)+about), " ")
		fmt.Fprintf(w, "%s  %s\n", a.paint(dim, moment(c.At)), web.Plain(line))
		for _, text := range []string{details(c), c.Text} {
			if text != "" {
				fmt.Fprintf(w, "    %s\n", strings.ReplaceAll(web.Plain(text), "\n", "\n    "))
			}
		}
		scope = scope || c.Action == "updated_scope"
	}
	if scope {
		fmt.Fprintln(w, "\nThe scope has changed. Read it again: flawtrail scope")
	}
	if all.More {
		if goesOn {
			fmt.Fprintln(w, "\nThere are more. Run it again for the next.")
		} else {
			fmt.Fprintln(w, "\nThere are more. See them with --limit 0.")
		}
	}
}

var capitals = regexp.MustCompile(`[A-Z]`)

// details writes what a change says besides its text, such as "from low to high".
func details(c flawtrail.Change) string {
	var out []string
	from, to := c.Details["from"], c.Details["to"]
	moved := from != nil && to != nil
	if moved {
		out = append(out, fmt.Sprintf("from %v to %v", from, to))
	}
	for _, name := range slices.Sorted(maps.Keys(c.Details)) {
		v := c.Details[name]
		if list, ok := v.([]any); ok {
			texts := make([]string, len(list))
			for i, x := range list {
				texts[i] = fmt.Sprint(x)
			}
			v = strings.Join(texts, ", ")
		}
		if v == nil || v == "" || v == false || v == 0.0 || name == "own" || (moved && (name == "from" || name == "to")) {
			continue
		}
		name = strings.ToLower(capitals.ReplaceAllString(name, " $0"))
		if v == true {
			out = append(out, name)
			continue
		}
		out = append(out, fmt.Sprintf("%s %v", name, v))
	}
	return strings.Join(out, "; ")
}
