package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
)

func (a *app) inboxCommand() *cobra.Command {
	var state string
	c := &cobra.Command{
		Use:   "inbox",
		Short: "Report something that belongs to no engagement of yours",
		Long: `The inbox is for a vulnerability in a system that none of your engagements cover. A person
there finds its place, or dismisses it. This lists what you reported, and what came of it.`,
		Example: `  flawtrail inbox
  flawtrail inbox --state waiting --json
  flawtrail inbox add finding.md --hint "Linked from the login page. The certificate says Payments."`,
		Args: cobra.NoArgs,
	}
	c.Flags().StringVar(&state, "state", "", "only those in this state: "+strings.Join(options(flawtrail.ReportStates), ", "))
	readState := oneOf(c, "state", flawtrail.ReportStates)
	c.RunE = func(cmd *cobra.Command, _ []string) error {
		st, err := readState(state)
		if err != nil {
			return err
		}
		s, err := a.connect()
		if err != nil {
			return err
		}
		list, err := s.client.Reports(cmd.Context(), st)
		if err != nil {
			return err
		}
		return a.print(list, func(w io.Writer) {
			if len(list) == 0 {
				fmt.Fprintln(w, "You have nothing in the inbox.")
				return
			}
			t := &table{heads: []string{"Report", "Severity", "State", "Title", "What came of it"}, wide: 3}
			for _, r := range list {
				came := r.Reason
				if r.Finding != nil {
					came = first(r.Finding.Ref, r.Finding.ID)
				}
				t.add(r.ID, cell{string(r.Severity), severityStyle(r.Severity)}, words(string(r.State)), r.Title, came)
			}
			a.table(w, t)
		})
	}
	c.AddCommand(a.inboxAddCommand())
	return c
}

func (a *app) inboxAddCommand() *cobra.Command {
	var f findingFile
	var evidence []string
	var hint string
	var dryRun bool
	c := &cobra.Command{
		Use:   "add [file.md]",
		Short: "Report it to the inbox",
		Long: `Report it to the inbox: from a Markdown file, as flawtrail new reads it, or from flags. A
flag comes before what the file says.`,
		Example: `  flawtrail inbox add finding.md --hint "Linked from the login page. The certificate says Payments."
  flawtrail inbox add --title "Old admin page without a password" --severity high \
      --affected https://old.example/admin --hint "Found in the DNS of the portal"`,
		Args: cobra.MaximumNArgs(1),
	}
	read := a.findingFlags(c, &f)
	c.Flags().StringArrayVar(&evidence, "evidence", nil, "a file with proof; can be repeated")
	c.Flags().StringVar(&f.fingerprint, "fingerprint", "", "your own name for the problem: a second report with it adds to the first")
	c.Flags().StringVar(&hint, "hint", "", "where you came across it, and who might own it")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be sent, and send nothing")
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if err := read(); err != nil {
			return err
		}
		for _, path := range evidence {
			f.proof = append(f.proof, proof{file: path})
		}
		if len(args) == 1 {
			text, dir, err := a.readText(args[0])
			if err != nil {
				return err
			}
			f.over(readFindingFile(text, dir))
		}
		if f.title == "" {
			return fail(exitUsage, "the report has no title. Give it one with --title, or as title: at the top of the file")
		}
		return a.report(cmd.Context(), &f, hint, dryRun)
	}
	return c
}

func (a *app) report(ctx context.Context, f *findingFile, hint string, dryRun bool) error {
	pieces, err := a.readProof(f.proof)
	if err != nil {
		return err
	}
	if len(pieces) > flawtrail.MaxEvidence {
		return fail(exitUsage, "a report takes %d pieces of proof, and this has %d. Send those that show it best", flawtrail.MaxEvidence, len(pieces))
	}
	n := f.finding()
	out := flawtrail.NewReport{
		Title: n.Title, Severity: n.Severity, CVSSVector: n.CVSSVector, CWE: n.CWE, OWASP: n.OWASP, System: n.System, Affected: n.Affected, References: n.References,
		Description: n.Description, Impact: n.Impact, Steps: n.Steps, Recommendation: n.Recommendation, Fingerprint: n.Fingerprint, Hint: hint,
	}
	add := func() {
		for _, p := range pieces {
			out.Evidence = append(out.Evidence, p.evidence)
		}
	}
	if dryRun {
		add()
		return a.writeJSON(a.out, out)
	}
	s, err := a.connect()
	if err != nil {
		return err
	}
	a.warnOfSecrets(pieces)
	if err := s.upload(ctx, pieces); err != nil {
		return err
	}
	add()
	done, err := s.client.Report(ctx, out)
	if err != nil {
		return err
	}
	return a.print(done, func(w io.Writer) {
		fmt.Fprintln(w, web.Plain(done.Message))
		fmt.Fprintln(w, "What comes of it is in: flawtrail inbox")
	})
}
