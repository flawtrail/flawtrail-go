package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
	"github.com/flawtrail/flawtrail-go/signin/keystore"
)

func options[T ~string](list []T) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = string(v)
	}
	return out
}

// oneOf checks a flag against the values it can have, and completes them.
func oneOf[T ~string](c *cobra.Command, flag string, list []T) func(string) (T, error) {
	names := options(list)
	_ = c.RegisterFlagCompletionFunc(flag, cobra.FixedCompletions(names, cobra.ShellCompDirectiveNoFileComp))
	return func(v string) (T, error) {
		v = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(v)), " ", "_")
		if v == "" || slices.Contains(names, v) {
			return T(v), nil
		}
		return "", fail(exitUsage, "--%s is one of %s", flag, strings.Join(names, ", "))
	}
}

func (a *app) findingsCommand() *cobra.Command {
	var state, severity string
	c := &cobra.Command{
		Use:   "findings",
		Short: "List the findings of the engagement",
		Example: `  flawtrail findings
  flawtrail findings --state triage
  flawtrail findings --severity high --json`,
		Args: cobra.NoArgs,
	}
	c.Flags().StringVar(&state, "state", "", "only those in this state: "+strings.Join(options(flawtrail.FindingStates), ", "))
	c.Flags().StringVar(&severity, "severity", "", "only those as bad as this: "+strings.Join(options(flawtrail.Severities), ", "))
	readState, readSeverity := oneOf(c, "state", flawtrail.FindingStates), oneOf(c, "severity", flawtrail.Severities)
	c.RunE = func(cmd *cobra.Command, _ []string) error {
		st, err := readState(state)
		if err != nil {
			return err
		}
		sev, err := readSeverity(severity)
		if err != nil {
			return err
		}
		s, id, err := a.work(cmd.Context())
		if err != nil {
			return err
		}
		list, err := s.client.Findings(cmd.Context(), id, flawtrail.FindingQuery{State: st})
		if err != nil {
			return err
		}
		if sev != "" {
			list = slices.DeleteFunc(list, func(f flawtrail.FindingSummary) bool { return f.Severity != sev })
		}
		return a.print(list, func(w io.Writer) {
			if len(list) == 0 {
				fmt.Fprintln(w, "No findings.")
				return
			}
			t := &table{heads: []string{"Finding", "Severity", "State", "System", "Title"}, wide: 4}
			for _, f := range list {
				ref, system := f.Ref, ""
				if ref == "" {
					// One in triage has no number yet.
					ref = f.ID
				}
				if f.System != nil {
					system = f.System.Key
				}
				t.add(ref, cell{string(f.Severity), severityStyle(f.Severity)}, words(string(f.State)), system, f.Title)
			}
			a.table(w, t)
		})
	}
	return c
}

func (a *app) findingCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "finding <finding>",
		Short: "Read one finding",
		Example: `  flawtrail finding F-03
  flawtrail finding PT-26-014-F03`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.connect()
			if err != nil {
				return err
			}
			id, err := a.findingID(cmd.Context(), s, args[0], engagementRef{})
			if err != nil {
				return err
			}
			f, err := s.client.Finding(cmd.Context(), id)
			if err != nil {
				return err
			}
			return a.print(f, func(w io.Writer) { a.finding(w, s, f) })
		},
	}
}

func (a *app) finding(w io.Writer, s *session, f *flawtrail.Finding) {
	title := f.Title
	if f.Ref != "" {
		title = f.Ref + "  " + title
	}
	fmt.Fprintln(w, a.paint(bold, web.Plain(title)))
	score, system, by := "", "", ""
	if f.CVSS != nil {
		score = fmt.Sprintf("%.1f, %s", f.CVSS.Score, f.CVSS.Vector)
	}
	if f.System != nil {
		system = f.System.Name + " (" + f.System.Key + ")"
	}
	if f.CreatedBy != nil {
		by = f.CreatedBy.Name + ", " + moment(f.CreatedAt)
	}
	a.facts(w, "Id", f.ID, "Severity", string(f.Severity), "CVSS", score, "State", words(string(f.State)), "Status", words(f.Status), "System", system,
		"CWE", f.CWE, "OWASP", f.OWASP, "Affected", strings.Join(f.Affected, "\n"), "References", strings.Join(f.References, "\n"), "Tags", strings.Join(f.Tags, ", "), "Written by", by,
		"Page", findingPage(s.address, f.EngagementID, f.ID, f.State))
	for _, k := range slices.Sorted(maps.Keys(f.Fields)) {
		if v := f.Fields[k]; v != nil && v != "" {
			a.facts(w, k, fmt.Sprint(v))
		}
	}
	for _, part := range [][2]string{{"Description", f.Description}, {"Impact", f.Impact}, {"Steps to reproduce", f.Steps}, {"Recommendation", f.Recommendation}} {
		if text := strings.TrimSpace(part[1]); text != "" {
			fmt.Fprintf(w, "\n%s\n\n%s\n", a.paint(bold, part[0]), web.Plain(text))
		}
	}
	if len(f.Evidence) > 0 {
		fmt.Fprintf(w, "\n%s\n\n", a.paint(bold, "Evidence"))
		t := &table{heads: []string{"Kind", "What it shows", "File", "For", "Id"}, wide: 1}
		for _, e := range f.Evidence {
			who := "the report"
			if e.Internal {
				who = "the team only"
			}
			t.add(string(e.Kind), e.Caption, e.FileName, who, e.ID)
		}
		a.table(w, t)
	}
	if len(f.Comments) > 0 {
		fmt.Fprintf(w, "\n%s\n", a.paint(bold, "Comments"))
		for _, c := range f.Comments {
			who := c.From
			if who == "" && c.By != nil {
				who = c.By.Name
			}
			if c.Visibility != "internal" {
				who += ", for the owners of the system too"
			}
			if c.Resolved {
				who += ", resolved"
			}
			fmt.Fprintf(w, "\n%s\n%s\n", a.paint(dim, web.Plain(moment(c.CreatedAt)+"  "+who)), web.Plain(strings.TrimSpace(c.Text)))
		}
	}
	todos := make([]string, len(f.Todos))
	for i, t := range f.Todos {
		todos[i] = strings.TrimSpace(t.Section + ": " + t.Text)
	}
	if len(todos)+len(f.Empty)+len(f.CanUpdate) == 0 && f.Why == "" {
		return
	}
	fmt.Fprintln(w)
	a.facts(w, "Still to write", strings.Join(todos, "\n"), "Empty", strings.Join(f.Empty, ", "), "You can change", strings.Join(f.CanUpdate, ", "), "Not the rest", f.Why, "Revision", f.Revision)
}

// findingFlags are what somebody can say about a finding in a command. What it returns reads them.
func (a *app) findingFlags(c *cobra.Command, f *findingFile) func() error {
	var severity string
	fl := c.Flags()
	fl.StringVar(&f.title, "title", "", "what is wrong, and where")
	fl.StringVar(&severity, "severity", "", strings.Join(options(flawtrail.Severities), ", ")+"; without it, what the CVSS vector says")
	fl.StringVar(&f.cvss, "cvss", "", "a vector of CVSS 3.1 or 4.0")
	fl.StringVar(&f.cwe, "cwe", "", "the CWE, such as 639")
	fl.StringVar(&f.owasp, "owasp", "", "the OWASP category, such as API1:2023")
	fl.StringVar(&f.system, "system", "", "the key or the name of the system, when the engagement has several")
	fl.StringArrayVar(&f.affected, "affected", nil, "an address or endpoint that has it; can be repeated")
	fl.StringArrayVar(&f.references, "reference", nil, "a link to read more; can be repeated")
	fl.StringVar(&f.description, "description", "", "what is wrong, as Markdown")
	fl.StringVar(&f.impact, "impact", "", "what somebody can do with it, as Markdown")
	fl.StringVar(&f.steps, "steps", "", "how to see it for yourself, as Markdown")
	fl.StringVar(&f.recommendation, "recommendation", "", "how to fix it, as Markdown")
	read := oneOf(c, "severity", flawtrail.Severities)
	return func() (err error) {
		f.severity, err = read(severity)
		return err
	}
}

// readFields reads key=value.
func readFields(list []string) (map[string]any, error) {
	var out map[string]any
	for _, kv := range list {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fail(exitUsage, "write --field as key=value, not %q", kv)
		}
		if out == nil {
			out = map[string]any{}
		}
		out[k] = v
	}
	return out, nil
}

func (a *app) newCommand() *cobra.Command {
	var f findingFile
	var teamNote string
	var fields, evidence []string
	var dryRun bool
	c := &cobra.Command{
		Use:   "new [file.md]",
		Short: "Submit a finding",
		Long: `Submit a finding: from a Markdown file, from flags, or written in your editor when
you give neither. A flag comes before what the file says.

The file is what Flawtrail itself reads and writes: properties at the top between ---,
then sections such as Description, Impact, Steps to reproduce, Recommendation and
Evidence, under a heading each. Pictures and blocks of code under Evidence become
proof. One file is one finding here; Flawtrail's own import takes many.

It waits in triage until a person has read it, and until then flawtrail edit corrects it.
If you signed in with --direct and chose Write in my name, it is your draft at once.

What is only for the team goes in --team-note: what you aren't sure of, what would change
the rating, which test account you used. It is never in the report.`,
		Example: `  flawtrail new finding.md
  flawtrail new
  flawtrail new --title "Any customer can read the orders of others" --severity high \
      --affected "GET /api/orders/{id}" --description "The API never checks whose order it is." \
      --evidence request.txt --evidence order.png \
      --team-note "Sure of reading. Not tried: changing an order, which would make it worse."`,
		Args: cobra.MaximumNArgs(1),
	}
	read := a.findingFlags(c, &f)
	fl := c.Flags()
	fl.StringArrayVar(&evidence, "evidence", nil, "a file with proof; can be repeated")
	fl.StringArrayVar(&fields, "field", nil, "a field of this engagement, as key=value; can be repeated")
	fl.StringVar(&f.fingerprint, "fingerprint", "", "your own name for the problem: a second finding with it adds to the first")
	fl.StringVar(&f.template, "template", "", "the id of a template that fills in the rest")
	fl.StringVar(&teamNote, "team-note", "", "only for the team, never in the report")
	fl.BoolVar(&dryRun, "dry-run", false, "show what would be sent, and send nothing")
	c.RunE = func(cmd *cobra.Command, args []string) error {
		err := read()
		if err != nil {
			return err
		}
		if f.fields, err = readFields(fields); err != nil {
			return err
		}
		for _, path := range evidence {
			f.proof = append(f.proof, proof{file: path})
		}
		draft := ""
		switch {
		case len(args) == 1:
			text, dir, err := a.readText(args[0])
			if err != nil {
				return err
			}
			f.over(readFindingFile(text, dir))
		case f.title == "":
			if draft, err = a.writeInEditor(cmd.Context(), &f); err != nil {
				return err
			}
		}
		if f.title == "" {
			return fail(exitUsage, "the finding has no title. Give it one with --title, or as title: at the top of the file")
		}
		err = a.submit(cmd.Context(), &f, teamNote, dryRun)
		if draft != "" {
			if err != nil || dryRun {
				a.say("What you wrote is in %s", draft)
			} else {
				_ = os.Remove(draft)
			}
		}
		return err
	}
	return c
}

// readText reads a text file, or the input with -, and says what folder its pictures are in.
func (a *app) readText(path string) (string, string, error) {
	if path == "-" {
		b, err := io.ReadAll(io.LimitReader(a.in, maxFile+1))
		return decode(b), a.dir, err
	}
	b, err := a.readFile(path)
	return decode(b), filepath.Dir(a.abs(path)), err
}

func (a *app) abs(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(a.dir, path)
}

// maxFile is the largest file that Flawtrail takes.
const maxFile = 25 << 20

func (a *app) readFile(path string) ([]byte, error) {
	info, err := os.Stat(a.abs(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fail(exitUsage, "there is no file %s", path)
	}
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fail(exitUsage, "%s is a folder, not a file", path)
	}
	if info.Size() > maxFile {
		return nil, fail(exitUsage, "%s is larger than 25 MB, which is the most that Flawtrail takes", path)
	}
	return os.ReadFile(a.abs(path))
}

const emptyFinding = `---
title:
severity: medium
cvss:
cwe:
system:
affected:
  -
---

<!-- Write the finding here, save, and close the editor. Without a title nothing is sent.
     severity is critical, high, medium, low or info. Leave out what you don't know. -->

## Description

## Impact

## Steps to reproduce

## Recommendation

## Evidence
`

// writeInEditor lets the person write the finding in their editor. It returns the file they wrote.
func (a *app) writeInEditor(ctx context.Context, f *findingFile) (string, error) {
	if !a.terminal[0] || !a.terminal[1] {
		return "", fail(exitUsage, "say what the finding is: with a file, or with --title. There is no terminal here to open an editor in")
	}
	p, err := a.where()
	if err != nil {
		return "", err
	}
	path := filepath.Join(p.state, fmt.Sprintf("new-finding-%s.md", a.now().Format("20060102-150405")))
	if err := keystore.WriteFile(path, []byte(emptyFinding)); err != nil {
		return "", err
	}
	args := a.editor()
	cmd := exec.CommandContext(ctx, args[0], append(args[1:], path)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = a.files[0], a.files[1], a.files[2]
	if err := cmd.Run(); err != nil {
		return "", fail(exitWrong, "the editor %q didn't end well: %v. Choose another in the variable EDITOR. The file is %s", strings.Join(args, " "), err, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	written := readFindingFile(decode(b), a.dir)
	if written.title == "" && string(b) == emptyFinding {
		_ = os.Remove(path)
		return "", fail(exitUsage, "you wrote nothing, so nothing was sent")
	}
	f.over(written)
	if f.title == "" {
		return "", fail(exitUsage, "it has no title, so nothing was sent. What you wrote is in %s: add title: at the top and run flawtrail new with that file", path)
	}
	return path, nil
}

// editor is the person's editor, with its arguments: EDITOR can be "code --wait".
func (a *app) editor() []string {
	for _, name := range []string{"VISUAL", "EDITOR"} {
		v := strings.TrimSpace(a.env(name))
		if v == "" {
			continue
		}
		// A path with spaces, without arguments.
		if _, err := os.Stat(v); err == nil {
			return []string{v}
		}
		if v[0] == '"' {
			if path, rest, ok := strings.Cut(v[1:], `"`); ok {
				return append([]string{path}, strings.Fields(rest)...)
			}
		}
		return strings.Fields(v)
	}
	if runtime.GOOS == "windows" {
		return []string{"notepad"}
	}
	return []string{"vi"}
}

// submit sends a finding, with its evidence.
func (a *app) submit(ctx context.Context, f *findingFile, teamNote string, dryRun bool) error {
	evidence, err := a.readProof(f.proof)
	if err != nil {
		return err
	}
	out := f.finding()
	out.TeamNote = teamNote
	if dryRun {
		for _, e := range evidence {
			out.Evidence = append(out.Evidence, e.evidence)
		}
		return a.writeJSON(a.out, out)
	}
	s, id, err := a.work(ctx)
	if err != nil {
		return err
	}
	a.warnOfSecrets(evidence)
	if err := s.upload(ctx, evidence); err != nil {
		return err
	}
	var all []flawtrail.Evidence
	for _, e := range evidence {
		all = append(all, e.evidence)
	}
	first := min(len(all), flawtrail.MaxEvidence)
	out.Evidence = all[:first]
	done, err := s.client.Submit(ctx, id, out)
	if err != nil {
		return err
	}
	if len(all) > first {
		if _, err := s.addEvidence(ctx, done.FindingID, all[first:]); err != nil {
			return fmt.Errorf("the finding is in, but not all of its proof: %w", err)
		}
	}
	return a.print(done, func(w io.Writer) {
		// The server names its own tool for it.
		fmt.Fprintln(w, web.Plain(strings.ReplaceAll(done.Message, "update_finding", "flawtrail edit "+done.FindingID)))
		if done.Ref == "" {
			fmt.Fprintln(w, "Its id until it has a number: "+web.Plain(done.FindingID))
		}
		fmt.Fprintln(w, findingPage(s.address, done.EngagementID, done.FindingID, done.State))
	})
}

func (a *app) editCommand() *cobra.Command {
	var f findingFile
	var fields []string
	var revision string
	var dryRun bool
	c := &cobra.Command{
		Use:   "edit <finding> [file.md]",
		Short: "Correct a finding",
		Long: `Correct a finding: your own while it waits in triage, and in others what nobody has written
yet. flawtrail finding says what you can change. Only what you give changes: with flags, or
with a file as flawtrail new reads it, of which the proof isn't sent again.

A text, --affected and --reference take the place of what was there, so give all of it. An
empty one, as in --impact "", clears it. The text from before is kept as a version.

When somebody else wrote in the finding too, it asks you to read that first, and to say
with --revision which text you read.`,
		Example: `  flawtrail edit cmy5clg0u00am08ulyr5fbf9k --severity medium
  flawtrail edit F-03 --affected "GET /api/orders/{id}" --affected "GET /api/invoices/{id}"
  flawtrail edit F-03 finding.md --revision iMZ5Z9-CwiacWjzW`,
		Args: cobra.RangeArgs(1, 2),
	}
	read := a.findingFlags(c, &f)
	c.Flags().StringArrayVar(&fields, "field", nil, "a field of this engagement, as key=value; can be repeated")
	c.Flags().StringVar(&revision, "revision", "", "the text you read, from flawtrail finding")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be sent, and send nothing")
	c.RunE = func(cmd *cobra.Command, args []string) error {
		err := read()
		if err != nil {
			return err
		}
		if f.fields, err = readFields(fields); err != nil {
			return err
		}
		if len(args) == 2 {
			text, dir, err := a.readText(args[1])
			if err != nil {
				return err
			}
			file := readFindingFile(text, dir)
			if len(file.proof) > 0 {
				a.say("The proof in %s isn't sent. For more proof: flawtrail evidence add %s", args[1], args[0])
			}
			f.over(file)
		}
		u := f.update(cmd.Flags().Changed)
		if reflect.DeepEqual(u, flawtrail.FindingUpdate{}) {
			return fail(exitUsage, "say what to change: with flags such as --severity, or with a file")
		}
		u.Revision = revision
		if dryRun {
			return a.writeJSON(a.out, u)
		}
		return a.update(cmd.Context(), args[0], u)
	}
	return c
}

// update is what to change: what has a value, and what somebody gave an empty one.
func (f *findingFile) update(given func(flag string) bool) flawtrail.FindingUpdate {
	u := flawtrail.FindingUpdate{Severity: f.severity, Affected: f.affected, References: f.references, Fields: f.fields}
	for _, t := range []struct {
		flag string
		from *string
		to   **string
	}{{"title", &f.title, &u.Title}, {"cvss", &f.cvss, &u.CVSSVector}, {"cwe", &f.cwe, &u.CWE}, {"owasp", &f.owasp, &u.OWASP}, {"system", &f.system, &u.System},
		{"description", &f.description, &u.Description}, {"impact", &f.impact, &u.Impact}, {"steps", &f.steps, &u.Steps}, {"recommendation", &f.recommendation, &u.Recommendation}} {
		if *t.from != "" || given(t.flag) {
			*t.to = t.from
		}
	}
	for _, list := range []*[]string{&u.Affected, &u.References} {
		*list = slices.DeleteFunc(*list, func(s string) bool { return strings.TrimSpace(s) == "" })
	}
	for k, v := range u.Fields {
		if v == "" {
			u.Fields[k] = nil
		}
	}
	return u
}

// writing are the changes that put something in a finding.
var writing = []string{"edited_finding", "reused_text", "restored_finding_version", "changed_severity"}

// update sends a change. Without a revision it is about what the finding says now, so then nobody else may have written in it.
func (a *app) update(ctx context.Context, ref string, u flawtrail.FindingUpdate) error {
	s, err := a.connect()
	if err != nil {
		return err
	}
	id, err := a.findingID(ctx, s, ref, engagementRef{})
	if err != nil {
		return err
	}
	if u.Revision == "" {
		f, err := s.client.Finding(ctx, id)
		if err != nil {
			return err
		}
		if f.Revision == "" {
			return fail(exitWrong, "this Flawtrail can't change a finding from here. That needs 0.1.0-beta.15")
		}
		u.Revision = f.Revision
		q := flawtrail.ChangeQuery{Since: f.CreatedAt.UTC().Format(time.RFC3339), Limit: flawtrail.MaxChanges}
		for more := true; more; {
			page, err := s.client.FindingChanges(ctx, id, q)
			if err != nil {
				return err
			}
			for _, c := range page.Changes {
				if slices.Contains(writing, c.Action) {
					who := "somebody"
					if c.By != nil {
						who = c.By.Name
					}
					return fail(exitLater, "%s wrote in it too, %s, so nothing was changed. Read it with flawtrail finding %s, keep what they wrote, and send this again with --revision %s", who, moment(c.At), ref, f.Revision)
				}
			}
			more, q.Since = page.More, page.Next
		}
	}
	done, err := s.client.UpdateFinding(ctx, id, u)
	if _, changed := flawtrail.Changed(err); changed {
		return fail(exitLater, "somebody changed it since you read it, so nothing was changed. Read it with flawtrail finding %s, and send your change again with the revision it has then", ref)
	}
	if err != nil {
		return err
	}
	return a.print(done, func(w io.Writer) {
		fmt.Fprintln(w, web.Plain(done.Message))
		a.facts(w, "Changed", strings.Join(done.Changed, ", "), "Not changed", strings.Join(done.Left, ", "), "Revision", done.Revision)
	})
}

func (a *app) commentCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "comment <finding> <text>",
		Short: "Say something about a finding that only the team reads",
		Long: `Say something about a finding that only the team reads: an answer, what you checked again,
what you aren't sure of. It is never in the report. With - or without a text it comes from
the input. Passwords and tokens are taken out, as flawtrail run does.`,
		Example: `  flawtrail comment F-03 "Tried again after the fix: 403 now, for the invoices too."
  flawtrail comment cmy5clg0u00am08ulyr5fbf9k - < answer.txt`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			text, err := a.typed(args[1:], "the comment")
			if err != nil {
				return err
			}
			if text, err = a.hide(text); err != nil {
				return err
			}
			s, err := a.connect()
			if err != nil {
				return err
			}
			id, err := a.findingID(cmd.Context(), s, args[0], engagementRef{})
			if err != nil {
				return err
			}
			done, err := s.client.Comment(cmd.Context(), id, text)
			if err != nil {
				return err
			}
			return a.print(done, func(w io.Writer) { fmt.Fprintln(w, "The team can read it.") })
		},
	}
}

// typed is a text that stands after a command, or comes from the input.
func (a *app) typed(args []string, what string) (string, error) {
	text := strings.Join(args, " ")
	if text == "" && a.terminal[0] {
		return "", fail(exitUsage, "write %s after the command, in quotes", what)
	}
	if text == "" || text == "-" {
		b, err := io.ReadAll(bufio.NewReader(io.LimitReader(a.in, 1<<20)))
		if err != nil {
			return "", err
		}
		text = decode(b)
	}
	if text = strings.TrimSpace(text); text == "" {
		return "", fail(exitUsage, "%s is empty", what)
	}
	return text, nil
}

// hide takes the secrets out of a text, and says so.
func (a *app) hide(text string) (string, error) {
	finder, err := a.finder()
	if err != nil {
		return "", err
	}
	text, found := finder.Hide(text)
	if len(found) > 0 {
		a.say("Hidden: %s.", strings.Join(found, ", "))
	}
	return text, nil
}

func (a *app) noteCommand() *cobra.Command {
	var finding string
	c := &cobra.Command{
		Use:   "note <text>",
		Short: "Write in the engagement's journal",
		Long: `Write in the engagement's journal: what you tested, found or ruled out. With - or without
a text it comes from the input.`,
		Example: `  flawtrail note "Checked the password reset: tokens work once, and end after an hour."
  flawtrail note --finding F-03 "Also there in the mobile API."
  flawtrail note - < notes.txt`,
		RunE: func(cmd *cobra.Command, args []string) error {
			text, err := a.typed(args, "the note")
			if err != nil {
				return err
			}
			s, id, err := a.work(cmd.Context())
			if err != nil {
				return err
			}
			note := flawtrail.NewNote{Body: text}
			if finding != "" {
				if note.FindingID, err = a.findingID(cmd.Context(), s, finding, engagementRef{ref: id, id: true}); err != nil {
					return err
				}
			}
			done, err := s.client.AddNote(cmd.Context(), id, note)
			if err != nil {
				return err
			}
			return a.print(done, func(w io.Writer) { fmt.Fprintln(w, "It is in the journal.") })
		},
	}
	c.Flags().StringVar(&finding, "finding", "", "the finding it is about, such as F-03")
	return c
}
