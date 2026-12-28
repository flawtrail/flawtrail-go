package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
	"github.com/flawtrail/flawtrail-go/secrets"
)

// proof is a piece of evidence as somebody gave it: a file, or a text that is here already.
type proof struct {
	file, caption string
	internal      bool
	evidence      flawtrail.Evidence
}

// piece is evidence that is ready to go, but for the file that has to be sent first.
type piece struct {
	evidence flawtrail.Evidence
	upload   []byte
}

// maxText is how long one text of evidence can be.
const maxText = 65_536

// decode reads a text file as people have them: PowerShell writes UTF-16.
func decode(b []byte) string {
	little, big := bytes.HasPrefix(b, []byte{0xff, 0xfe}), bytes.HasPrefix(b, []byte{0xfe, 0xff})
	if !little && !big {
		return strings.ToValidUTF8(string(bytes.TrimPrefix(b, []byte("\ufeff"))), "\ufffd")
	}
	units := make([]uint16, 0, len(b)/2)
	for i := 2; i+1 < len(b); i += 2 {
		if little {
			units = append(units, uint16(b[i])|uint16(b[i+1])<<8)
		} else {
			units = append(units, uint16(b[i+1])|uint16(b[i])<<8)
		}
	}
	return string(utf16.Decode(units))
}

var (
	requestLine = regexp.MustCompile(`^[A-Z]{3,10} \S+(?: HTTP/\d(?:\.\d)?)?[ \t]*$`)
	statusLine  = regexp.MustCompile(`^HTTP/\d(?:\.\d)? \d{3}(?:[^\w].*)?$`)
	headerLine  = regexp.MustCompile(`^[\w-]+:\s`)
	separator   = regexp.MustCompile(`\n[ \t]*[-=]{3,}[ \t]*(?:\n\s*)?$`)
)

// readHTTP splits a raw request and its response, as Flawtrail does
// (packages/core/src/ai-finding.ts). ok is false when it is something else.
func readHTTP(raw string) (request, response string, ok bool) {
	text := strings.TrimRight(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(raw), " \t\n")
	text = strings.TrimLeft(text, "\n")
	lines := strings.Split(text, "\n")
	if statusLine.MatchString(lines[0]) {
		return "", text, true
	}
	if !requestLine.MatchString(lines[0]) || (!strings.Contains(lines[0], "HTTP/") && (len(lines) < 2 || !headerLine.MatchString(lines[1]))) {
		return "", "", false
	}
	for i := 1; i < len(lines); i++ {
		if statusLine.MatchString(lines[i]) {
			return strings.TrimRight(separator.ReplaceAllString(strings.Join(lines[:i], "\n"), ""), " \t\n"), strings.Join(lines[i:], "\n"), true
		}
	}
	return text, "", true
}

// readProof reads the files that evidence is in.
func (a *app) readProof(list []proof) ([]piece, error) {
	out := make([]piece, 0, len(list))
	for _, p := range list {
		if p.file == "" {
			out = append(out, piece{evidence: p.evidence})
			continue
		}
		var b []byte
		var err error
		name := filepath.Base(p.file)
		if p.file == "-" {
			b, err = io.ReadAll(io.LimitReader(a.in, maxFile+1))
			name = ""
		} else {
			b, err = a.readFile(p.file)
		}
		if err != nil {
			return nil, err
		}
		e, err := readEvidence(b, name)
		if err != nil {
			return nil, err
		}
		e.evidence.Caption, e.evidence.Internal = p.caption, p.internal
		out = append(out, *e)
	}
	return out, nil
}

// readEvidence finds out what a file is by what is in it, not by its name.
func readEvidence(b []byte, name string) (*piece, error) {
	shown := name
	if shown == "" {
		shown = "The input"
	}
	switch kind := http.DetectContentType(b); {
	case len(b) == 0:
		return nil, fail(exitUsage, "%s is empty", shown)
	case kind == "image/png", kind == "image/jpeg", kind == "image/gif", kind == "image/webp":
		return &piece{evidence: flawtrail.Evidence{Kind: flawtrail.Image, FileName: name}, upload: b}, nil
	case kind == "application/pdf":
		return &piece{evidence: flawtrail.Evidence{Kind: flawtrail.File, FileName: name}, upload: b}, nil
	}
	utf16File := bytes.HasPrefix(b, []byte{0xff, 0xfe}) || bytes.HasPrefix(b, []byte{0xfe, 0xff})
	if !utf16File && (bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b)) {
		return nil, fail(exitUsage, "%s can't be proof: Flawtrail takes PNG, JPEG, GIF, WebP, PDF and text", shown)
	}
	text := decode(b)
	e := flawtrail.Evidence{Kind: flawtrail.Output, Body: strings.TrimRight(text, "\r\n")}
	if request, response, ok := readHTTP(text); ok {
		e = flawtrail.Evidence{Kind: flawtrail.HTTP, Request: request, Response: response}
	}
	for _, s := range []string{e.Body, e.Request, e.Response} {
		if units(s) > maxText {
			return nil, fail(exitUsage, "%s is too long: a text can have 65,536 letters. Cut it to what shows the problem", shown)
		}
	}
	return &piece{evidence: e}, nil
}

// units is how long a text is for the server, which counts as JavaScript does.
func units(s string) int {
	n := 0
	for _, r := range s {
		n += max(utf16.RuneLen(r), 1)
	}
	return n
}

// warnOfSecrets says when proof seems to have a password in it. That can be the point of it, so it is sent.
func (a *app) warnOfSecrets(list []piece) {
	var found []string
	for _, p := range list {
		for _, s := range []string{p.evidence.Body, p.evidence.Request, p.evidence.Response} {
			_, what := secrets.Hide(s)
			for _, w := range what {
				if !slices.Contains(found, w) {
					found = append(found, w)
				}
			}
		}
	}
	if len(found) > 0 {
		a.say("Look at the proof in Flawtrail: it seems to have %s in it, and the report shows it as it is.", strings.Join(found, ", "))
	}
}

func (s *session) upload(ctx context.Context, list []piece) error {
	for i := range list {
		if list[i].upload == nil {
			continue
		}
		done, err := s.client.Upload(ctx, bytes.NewReader(list[i].upload), int64(len(list[i].upload)))
		if err != nil {
			return fmt.Errorf("%s: %w", list[i].evidence.FileName, err)
		}
		list[i].evidence.FileID, list[i].evidence.Kind = done.FileID, done.Kind
	}
	return nil
}

// addEvidence sends evidence, as many pieces at a time as the server takes.
func (s *session) addEvidence(ctx context.Context, finding string, all []flawtrail.Evidence) (*flawtrail.AddedEvidence, error) {
	total := &flawtrail.AddedEvidence{FindingID: finding}
	for part := range slices.Chunk(all, flawtrail.MaxEvidence) {
		done, err := s.client.AddEvidence(ctx, finding, flawtrail.EvidenceBatch{Evidence: part})
		if err != nil {
			if total.AddedEvidence > 0 {
				err = fmt.Errorf("%d of %d pieces were added: %w", total.AddedEvidence, len(all), err)
			}
			return total, err
		}
		total.AddedEvidence += done.AddedEvidence
		total.EvidenceIDs = append(total.EvidenceIDs, done.EvidenceIDs...)
		total.Message = done.Message
	}
	return total, nil
}

func (a *app) evidenceCommand() *cobra.Command {
	c := &cobra.Command{Use: "evidence", Short: "Add proof to a finding, or take it away"}
	var caption string
	var internal bool
	add := &cobra.Command{
		Use:   "add <finding> <files…>",
		Short: "Add files to a finding, as proof",
		Long: `Add files to a finding, as proof: pictures (PNG, JPEG, GIF, WebP), PDF files, raw HTTP
requests with their responses, and any other text, such as what a tool said. What it is
shows from what is in the file. - is the input.

That works until the owners of the system have the finding. Once somebody on the team has
accepted it, what you add is internal, and a person decides whether it goes in the report.`,
		Example: `  flawtrail evidence add F-03 order.png request.txt
  nmap -sV app.example | flawtrail evidence add F-03 - --caption "Open ports"`,
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			var list []proof
			for _, path := range args[1:] {
				list = append(list, proof{file: path, caption: caption, internal: internal})
			}
			pieces, err := a.readProof(list)
			if err != nil {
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
			a.warnOfSecrets(pieces)
			if err := s.upload(cmd.Context(), pieces); err != nil {
				return err
			}
			all := make([]flawtrail.Evidence, len(pieces))
			for i, p := range pieces {
				all[i] = p.evidence
			}
			done, err := s.addEvidence(cmd.Context(), id, all)
			if err != nil {
				return err
			}
			return a.print(done, func(w io.Writer) {
				fmt.Fprintf(w, "%s added to %s.\n", capital(count(done.AddedEvidence, "piece of evidence", "pieces of evidence")), web.Plain(args[0]))
				if done.Message != "" {
					fmt.Fprintln(w, web.Plain(done.Message))
				}
				if len(done.EvidenceIDs) > 0 {
					fmt.Fprintf(w, "To take it away again: flawtrail evidence remove %s\n", web.Plain(strings.Join(done.EvidenceIDs, " ")))
				}
			})
		},
	}
	add.Flags().StringVar(&caption, "caption", "", "what it shows, in a line")
	add.Flags().BoolVar(&internal, "internal", false, "only for the team: not in the report")
	c.AddCommand(add, &cobra.Command{
		Use:   "remove <evidence…>",
		Short: "Take away proof that you added",
		Long: `Take away proof that you added yourself, such as when there is a password in it. That works
until somebody has accepted the finding. The ids are in flawtrail finding.`,
		Example: `  flawtrail evidence remove cmy5clg0u00am08ulyr5fbf9k`,
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := a.connect()
			if err != nil {
				return err
			}
			var gone []*flawtrail.RemovedEvidence
			for _, id := range args {
				done, err := s.client.RemoveEvidence(cmd.Context(), id)
				if err != nil {
					code, why := explain(err)
					return fail(code, "%s: %s", id, why)
				}
				gone = append(gone, done)
			}
			return a.print(gone, func(w io.Writer) {
				fmt.Fprintf(w, "%s removed.\n", capital(count(len(gone), "piece of evidence", "pieces of evidence")))
			})
		},
	})
	return c
}

func (a *app) importCommand() *cobra.Command {
	var tool, name string
	var informational bool
	c := &cobra.Command{
		Use:   "import <files…>",
		Short: "Send what a scanner found",
		Long: `Send what a scanner found: exports of Burp Suite (XML), Nessus (.nessus), Nuclei
(JSON lines), ZAP (JSON) and any tool that writes SARIF. - is the input. Each issue waits
in triage, and one that is there already isn't made again.`,
		Example: `  flawtrail import scan.nessus burp-issues.xml
  nuclei -u https://app.example -jsonl | flawtrail import -`,
		Args: cobra.MinimumNArgs(1),
	}
	c.Flags().StringVar(&tool, "tool", "", "which scanner, if it isn't found out: "+strings.Join(options(flawtrail.ScanTools), ", "))
	c.Flags().StringVar(&name, "name", "stdin", "what to call the input")
	c.Flags().BoolVar(&informational, "include-informational", false, "also what Nessus only informs about")
	readTool := oneOf(c, "tool", flawtrail.ScanTools)
	c.RunE = func(cmd *cobra.Command, args []string) error {
		scanner, err := readTool(tool)
		if err != nil {
			return err
		}
		// All are read first, so that a wrong name doesn't stop it halfway.
		scans := make([]flawtrail.Scan, len(args))
		for i, path := range args {
			text, _, err := a.readText(path)
			if err != nil {
				return err
			}
			called := filepath.Base(path)
			if path == "-" {
				called = name
			}
			if strings.TrimSpace(text) == "" {
				return fail(exitUsage, "%s is empty", called)
			}
			scans[i] = flawtrail.Scan{FileName: called, Content: strings.NewReader(text), Tool: scanner, IncludeInformational: informational}
		}
		s, id, err := a.work(cmd.Context())
		if err != nil {
			return err
		}
		type result struct {
			File string `json:"file"`
			*flawtrail.Imported
		}
		var done []result
		for _, scan := range scans {
			r, err := s.client.ImportScan(cmd.Context(), id, scan)
			if err != nil {
				return fmt.Errorf("%s: %w", scan.FileName, err)
			}
			done = append(done, result{scan.FileName, r})
			for _, w := range r.Warnings {
				a.say("%s: %s", scan.FileName, w)
			}
		}
		return a.print(done, func(w io.Writer) {
			t := &table{heads: []string{"File", "Scanner", "New", "Updated", "Known", "Left out"}}
			for _, r := range done {
				t.add(r.File, string(r.Tool), fmt.Sprint(r.Created), fmt.Sprint(r.Updated), fmt.Sprint(r.Unchanged), fmt.Sprint(r.Skipped))
			}
			a.table(w, t)
			fmt.Fprintln(w, "\nWhat is new waits in triage.")
		})
	}
	return c
}
