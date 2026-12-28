package flawtrail

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The tests here talk to a real Flawtrail with example data, and write in it. They run only
// when these three are set: see CONTRIBUTING.md.
func live(t *testing.T) (*Client, string, string) {
	t.Helper()
	address, token, code := os.Getenv("FLAWTRAIL_TEST_URL"), os.Getenv("FLAWTRAIL_TEST_TOKEN"), os.Getenv("FLAWTRAIL_TEST_ENGAGEMENT")
	if address == "" || token == "" || code == "" {
		t.Skip("FLAWTRAIL_TEST_URL, FLAWTRAIL_TEST_TOKEN and FLAWTRAIL_TEST_ENGAGEMENT aren't set")
	}
	c, err := New(address, WithToken(token))
	if err != nil {
		t.Fatal(err)
	}
	list, err := c.Engagements(t.Context(), EngagementQuery{IncludeClosed: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		if e.Code == code {
			return c, token, e.ID
		}
	}
	t.Fatal("no engagement ", code)
	return nil, "", ""
}

// The examples in the OpenAPI file leave fields out. The real answers have them all.
func TestLiveAnswersAreReadWhole(t *testing.T) {
	c, token, id := live(t)
	ctx := t.Context()
	png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\xf8\xcf\xc0\xf0\x1f\x00\x05\x00\x01\xff\x89\x99=\x1d\x00\x00\x00\x00IEND\xaeB`\x82"
	file, err := c.Upload(ctx, strings.NewReader(png), int64(len(png)))
	if err != nil {
		t.Fatal(err)
	}
	key := "live-" + time.Now().Format("150405.000")
	sent, err := c.Submit(ctx, id, NewFinding{
		Title: "Live test " + key, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", CWE: "639", OWASP: "API1:2023", Affected: []string{"GET /x"}, References: []string{"https://example.com/"},
		Description: Markdown("**Bold**, *italic*, ~~gone~~, `code` and [a link](https://example.com/).\n\n## Heading\n\n1. one\n2. two\n   - deeper\n\n> quote\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```http\nGET / HTTP/1.1\n```\n\n---\n\nend  \nof it"),
		Impact:      Plain("Plain *text*."), Fingerprint: key, Evidence: []Evidence{{Kind: file.Kind, FileID: file.FileID, FileName: "x.png", Caption: "A picture"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if again, err := c.Submit(ctx, id, NewFinding{Title: "Live test " + key, Fingerprint: key}); err != nil || !again.Merged || again.FindingID != sent.FindingID {
		t.Error(again, err)
	}
	f, err := c.Finding(ctx, sent.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"**Bold**", "*italic*", "~~gone~~", "`code`", "[a link](https://example.com/)", "Heading", "1. one", "- deeper", "> quote", "| 1 | 2 |", "```http\nGET / HTTP/1.1\n```", "---"} {
		if !strings.Contains(f.Description, part) {
			t.Errorf("no %q in:\n%s", part, f.Description)
		}
	}
	if f.CVSS == nil || f.CVSS.Score != 6.5 || f.Severity != Medium || len(f.Evidence) != 1 {
		t.Errorf("%+v", f)
	}
	if _, err := c.AddEvidence(ctx, f.ID, EvidenceBatch{Evidence: []Evidence{{Kind: Remark, Body: "x", Internal: true}}}); err != nil {
		t.Error(err)
	}
	if _, err := c.AddNote(ctx, id, NewNote{Body: "Live test", FindingID: f.ID}); err != nil {
		t.Error(err)
	}
	logged, err := c.AddLog(ctx, id, NewLogEntry{Key: key, StartedAt: time.Now().Add(-time.Minute), Tool: "Test " + key, FindingID: f.ID, Tags: []string{"live"}})
	if err != nil {
		t.Fatal(err)
	}
	if twice, err := c.AddLog(ctx, id, NewLogEntry{Key: key, StartedAt: time.Now(), Tool: "Live test"}); err != nil || twice.Known != 1 || twice.IDs[0] != logged.IDs[0] {
		t.Error(twice, err)
	}
	now := time.Now()
	if _, err := c.FinishLog(ctx, id, logged.IDs[0], LogEnd{EndedAt: &now, Outcome: "done", NoFinding: true}); err != nil {
		t.Error(err)
	}
	if _, err := c.FinishLog(ctx, id, logged.IDs[0], LogEnd{FindingID: f.ID}); err != nil {
		t.Error(err)
	}
	if page, err := c.LogPage(ctx, id, LogQuery{Search: key, Limit: 1}); err != nil || len(page.Entries) != 1 || page.Entries[0].Finding == nil || page.Entries[0].Finding.ID != f.ID {
		t.Error(page, err)
	}
	if _, err := c.Report(ctx, NewReport{Title: "Live test " + key, Hint: "Nowhere", Description: Markdown("- a\n- b")}); err != nil {
		t.Error(err)
	}

	severity := Low
	if u, err := c.UpdateFinding(ctx, f.ID, FindingUpdate{Revision: f.Revision, Severity: severity}); err != nil || u.Severity != Low || u.Revision == f.Revision {
		// The one from before the evidence was added is still right: that isn't text.
		t.Error(u, err)
	}
	if _, err := c.UpdateFinding(ctx, f.ID, FindingUpdate{Revision: "old", Severity: severity}); err == nil {
		t.Error("an old revision is taken")
	} else if _, changed := Changed(err); !changed {
		t.Error(err)
	}
	if _, err := c.Comment(ctx, f.ID, "Live test"); err != nil {
		t.Error(err)
	}
	added, err := c.AddEvidence(ctx, f.ID, EvidenceBatch{Evidence: []Evidence{{Kind: HTTP, Request: "GET / HTTP/1.1", Response: "HTTP/1.1 200 OK"}}})
	if err != nil || len(added.EvidenceIDs) != 1 {
		t.Fatal(added, err)
	}
	if e, err := c.Evidence(ctx, added.EvidenceIDs[0], EvidenceQuery{}); err != nil || e.Response != "HTTP/1.1 200 OK" || !e.CanUpdate {
		t.Error(e, err)
	}
	if picture, err := c.Evidence(ctx, f.Evidence[0].ID, EvidenceQuery{}); err != nil || picture.File == nil || (picture.Picture == nil && picture.Message == "") {
		t.Error(picture, err)
	}
	caption := "Better"
	if e, err := c.UpdateEvidence(ctx, added.EvidenceIDs[0], EvidenceUpdate{Caption: &caption}); err != nil || len(e.Changed) != 1 {
		t.Error(e, err)
	}
	if e, err := c.RemoveEvidence(ctx, added.EvidenceIDs[0]); err != nil || !e.Removed {
		t.Error(e, err)
	}
	lead, err := c.AddLead(ctx, id, "Live test "+key)
	if err != nil {
		t.Fatal(err)
	}
	done := true
	if l, err := c.UpdateLead(ctx, lead.ID, LeadChange{Done: &done, Outcome: "Nothing"}); err != nil || !l.Done {
		t.Error(l, err)
	}
	reports, err := c.Reports(ctx, ReportWaiting)
	if err != nil || len(reports) == 0 || !reports[0].CanUpdate {
		t.Fatal(reports, err)
	}
	if r, err := c.UpdateReport(ctx, reports[0].ID, ReportUpdate{Revision: reports[0].Revision, Hint: &caption}); err != nil || len(r.Changed) != 1 {
		t.Error(r, err)
	}

	for path, into := range map[string]any{
		"/engagements/" + id + "/leads": []Lead{}, "/engagements/" + id + "/leads?done=true": []Lead{}, "/findings/" + f.ID + "/changes?includeOwn=true": Changes{}, "/engagements/" + id + "/changes?includeOwn=true": Changes{},
		"/me": Me{}, "/engagements?includeClosed=true": []Engagement{}, "/engagements/" + id: EngagementDetails{}, "/engagements/" + id + "/findings": []FindingSummary{},
		"/engagements/" + id + "/log": LogPage{}, "/findings/" + f.ID: Finding{}, "/inbox": []InboxReport{}, "/tools": []Tool{}, "/requests": []Request{},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Address()+"/api/v1"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		out := reflect.New(reflect.TypeOf(into))
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(out.Interface()); err != nil || res.StatusCode != http.StatusOK {
			t.Errorf("GET %s: %d %v", path, res.StatusCode, err)
		}
	}
}

func TestLiveOpenAPIIsTheSame(t *testing.T) {
	c, _, _ := live(t)
	raw, err := c.OpenAPI(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var now, kept struct{ Paths, Components any }
	b, err := os.ReadFile("openapi/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	// The addresses in it are those of the server it came from.
	raw = bytes.ReplaceAll(raw, []byte(c.Address()), []byte("https://pentest.example.com"))
	if json.Unmarshal(raw, &now) != nil || json.Unmarshal(b, &kept) != nil || !reflect.DeepEqual(now, kept) {
		t.Error("the API of this server isn't the one in openapi/openapi.json: see CONTRIBUTING.md")
	}
}
