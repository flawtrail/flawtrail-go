package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
)

func engagementTable(list []flawtrail.Engagement) *table {
	t := &table{heads: []string{"Code", "Title", "Status", "Test period", "Takes findings"}, wide: 1}
	for _, e := range list {
		takes := "no"
		if e.AcceptsSubmissions {
			takes = "yes"
		}
		t.add(e.Code, e.Title, words(e.Status), period(e.StartDate, e.EndDate), takes)
	}
	return t
}

func (a *app) engagementsCommand() *cobra.Command {
	var all bool
	c := &cobra.Command{
		Use:   "engagements",
		Short: "List your engagements",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := a.connect()
			if err != nil {
				return err
			}
			list, err := s.client.Engagements(cmd.Context(), flawtrail.EngagementQuery{IncludeClosed: all})
			if err != nil {
				return err
			}
			return a.print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "You reach no engagement that is open. With --all you also see those that are closed.")
					return
				}
				a.table(w, engagementTable(list))
			})
		},
	}
	c.Flags().BoolVar(&all, "all", false, "also those that are delivered, closed or cancelled")
	return c
}

func (a *app) useCommand() *cobra.Command {
	var source string
	c := &cobra.Command{
		Use:   "use [code]",
		Short: "Choose the engagement for this folder",
		Long: `Choose the engagement for this folder and those below it. That goes into a small file,
.flawtrail, with the name of the server and the engagement. There is nothing secret in it.

Without a code it says which engagement this folder has.`,
		Example: `  flawtrail use PT-26-014
  flawtrail use PT-26-014 --source 198.51.100.7`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.connect()
			if err != nil {
				return err
			}
			var id string
			if len(args) == 1 {
				e, err := s.find(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				id = e.ID
			} else {
				named, err := a.namedEngagement()
				if err != nil {
					return err
				}
				if id, err = s.engagementID(cmd.Context(), named); err != nil {
					return err
				}
			}
			e, err := s.client.Engagement(cmd.Context(), id)
			if err != nil {
				return err
			}
			if len(args) == 1 {
				if err := a.writeFolder(&folder{Server: s.name, Engagement: e.ID, Code: e.Code, Source: source}); err != nil {
					return err
				}
			}
			return a.print(e, func(w io.Writer) {
				if len(args) == 1 {
					fmt.Fprintf(w, "This folder is for %s now: see %s.\n\n", web.Plain(e.Code), filepath.Join(a.dir, folderFile))
				}
				a.brief(w, e)
			})
		},
	}
	c.Flags().StringVar(&source, "source", "", "the address you test from, for the activity log")
	return c
}

func (a *app) writeFolder(f *folder) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(a.dir, folderFile)
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fail(exitWrong, "%s is there already and isn't a file", path)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// brief says what somebody needs to know before they start.
func (a *app) brief(w io.Writer, e *flawtrail.EngagementDetails) {
	takes := ""
	if !e.AcceptsSubmissions {
		takes = "It takes no findings or log entries now."
	}
	a.facts(w, "Engagement", e.Code+", "+e.Title, "Status", words(e.Status), "Test period", period(e.TestPeriod.Start, e.TestPeriod.End), "Note", takes, "Rules", e.Rules)
	list := func(title string, items []flawtrail.ScopeItem) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s\n", a.paint(bold, title))
		for _, i := range items {
			line := "  " + i.Value
			if i.Notes != "" {
				line += " (" + i.Notes + ")"
			}
			fmt.Fprintln(w, web.Plain(line))
		}
	}
	list("In scope", e.Scope.In)
	list("Out of scope, never test these", e.Scope.Out)
	if len(e.Scope.In) == 0 {
		fmt.Fprintln(w, "\nNothing is in scope yet. Ask before you test.")
	}
}
