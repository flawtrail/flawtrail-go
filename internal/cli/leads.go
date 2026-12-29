package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
)

func (a *app) leadsCommand() *cobra.Command {
	var done bool
	c := &cobra.Command{
		Use:   "leads",
		Short: "What is worth a look, for the whole team",
		Long: `What is worth a look and isn't a finding yet. The whole team works from this list, and it is
never in the report. The newest come first.`,
		Example: `  flawtrail leads
  flawtrail leads --done
  flawtrail leads add "/api/export takes any customer id, https://app.example. Not tried with two accounts."
  flawtrail leads done cmy5clg0u00am08ulyr5fbf9k "It checks the owner: 403 for 20 ids of others"
  flawtrail leads open cmy5clg0u00am08ulyr5fbf9k "Needs a second customer"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, id, err := a.work(cmd.Context())
			if err != nil {
				return err
			}
			list, err := s.client.Leads(cmd.Context(), id, flawtrail.LeadQuery{Done: done})
			if err != nil {
				return err
			}
			return a.print(list, func(w io.Writer) { a.leads(w, list, done) })
		},
	}
	c.Flags().BoolVar(&done, "done", false, "those that somebody is done with, and what came of them")
	c.AddCommand(a.leadAddCommand(), a.leadDoneCommand(), a.leadOpenCommand())
	return c
}

func (a *app) leads(w io.Writer, list []flawtrail.Lead, done bool) {
	if len(list) == 0 {
		if done {
			fmt.Fprintln(w, "Nobody is done with a lead yet.")
		} else {
			fmt.Fprintln(w, "No open leads.")
		}
		return
	}
	for i, l := range list {
		if i > 0 {
			fmt.Fprintln(w)
		}
		by := moment(l.CreatedAt)
		if l.By != nil {
			by = l.By.Name + ", " + by
		}
		fmt.Fprintln(w, web.Plain(l.Text))
		finding := ""
		if l.Finding != nil {
			finding = strings.TrimSpace(l.Finding.Ref + "  " + l.Finding.Title)
		}
		a.facts(w, "  Lead", l.ID, "  From", by, "  Outcome", l.Outcome, "  Finding", finding)
	}
}

func (a *app) leadAddCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "add <text>",
		Short: "Add a lead",
		Long: `Add a lead: what is worth a look and why, with the address. One at a time. With - or without
a text it comes from the input. Passwords and tokens are taken out, as flawtrail run does.`,
		Example: `  flawtrail leads add "/api/export takes any customer id, https://app.example. Not tried with two accounts."
  flawtrail leads add - < lead.txt`,
		RunE: func(cmd *cobra.Command, args []string) error {
			text, err := a.typed(args, "the lead")
			if err != nil {
				return err
			}
			if text, err = a.hide(text); err != nil {
				return err
			}
			s, id, err := a.work(cmd.Context())
			if err != nil {
				return err
			}
			added, err := s.client.AddLead(cmd.Context(), id, text)
			if err != nil {
				return err
			}
			return a.print(added, func(w io.Writer) {
				fmt.Fprintf(w, "It is in the list. When you know what came of it: flawtrail leads done %s \"…\"\n", web.Plain(added.ID))
			})
		},
	}
}

func (a *app) leadDoneCommand() *cobra.Command {
	var finding string
	c := &cobra.Command{
		Use:   "done <lead> [outcome]",
		Short: "Say what came of a lead",
		Long: `Say what came of a lead: what you ruled out and by what, or the finding it became. The ids
are in flawtrail leads.`,
		Example: `  flawtrail leads done cmy5clg0u00am08ulyr5fbf9k "It checks the owner: 403 for 20 ids of others"
  flawtrail leads done cmy5clg0u00am08ulyr5fbf9k --finding F-03`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 && finding == "" {
				return fail(exitUsage, "say what came of it, in quotes after the lead, or the finding it became with --finding")
			}
			outcome, err := a.hide(strings.Join(args[1:], " "))
			if err != nil {
				return err
			}
			s, err := a.connect()
			if err != nil {
				return err
			}
			yes := true
			change := flawtrail.LeadChange{Done: &yes, Outcome: outcome}
			if finding != "" {
				if change.FindingID, err = a.findingID(cmd.Context(), s, finding, engagementRef{}); err != nil {
					return err
				}
			}
			done, err := s.client.UpdateLead(cmd.Context(), args[0], change)
			if err != nil {
				return err
			}
			return a.print(done, func(w io.Writer) { fmt.Fprintln(w, "The lead is done.") })
		},
	}
	c.Flags().StringVar(&finding, "finding", "", "the finding it became, such as F-03")
	return c
}

func (a *app) leadOpenCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "open <lead> [what is missing]",
		Short: "Leave a lead open and say what is missing, or open it again",
		Long: `Say how far you are with a lead that isn't done, and what is missing: an account, a yes, more
time. One that was done is open again.`,
		Example: `  flawtrail leads open cmy5clg0u00am08ulyr5fbf9k "Needs a second customer. Reading my own works"
  flawtrail leads open cmy5clg0u00am08ulyr5fbf9k`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			outcome, err := a.hide(strings.Join(args[1:], " "))
			if err != nil {
				return err
			}
			s, err := a.connect()
			if err != nil {
				return err
			}
			no := false
			done, err := s.client.UpdateLead(cmd.Context(), args[0], flawtrail.LeadChange{Done: &no, Outcome: outcome})
			if err != nil {
				return err
			}
			return a.print(done, func(w io.Writer) { fmt.Fprintln(w, "The lead is open.") })
		},
	}
}
