package flawtrail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/flawtrail/flawtrail-go/internal/fake"
)

func setUp(t *testing.T, options ...Option) (*fake.Server, *Client) {
	t.Helper()
	s := fake.New()
	t.Cleanup(s.Close)
	c, err := New(s.URL, append([]Option{WithToken(fake.Token)}, options...)...)
	if err != nil {
		t.Fatal(err)
	}
	c.sleep = func(context.Context, time.Duration) error { return nil }
	return s, c
}

func TestNew(t *testing.T) {
	for address, want := range map[string]string{
		"https://pentest.example.com":              "https://pentest.example.com",
		"https://Pentest.example.com:443/login?x":  "https://pentest.example.com",
		" pentest.example.com/engagements ":        "https://pentest.example.com",
		"localhost:3000":                           "http://localhost:3000",
		"http://127.0.0.1:3000/":                   "http://127.0.0.1:3000",
		"http://[::1]:3000":                        "http://[::1]:3000",
		"https://pentest.example.com:8443/api/mcp": "https://pentest.example.com:8443",
	} {
		c, err := New(address, WithToken("sk_x"))
		if err != nil || c.Address() != want {
			t.Errorf("%s: %v %v, not %s", address, c, err, want)
		}
	}
	for _, address := range []string{"", "http://pentest.example.com", "ftp://x", "https://", "https://me:pass@pentest.example.com", "http://localhost.evil.example", "http://127.0.0.1.evil.example"} {
		if _, err := New(address, WithToken("sk_x")); err == nil {
			t.Errorf("%q is taken", address)
		} else if strings.Contains(err.Error(), "pass@") {
			t.Error("the error has the password in it")
		}
	}
	if _, err := New("https://pentest.example.com"); err == nil {
		t.Error("it works without a key")
	}
	if _, err := New("https://pentest.example.com", WithToken(" ")); err == nil {
		t.Error("it works with an empty key")
	}
}

func TestCalls(t *testing.T) {
	s, c := setUp(t, WithUserAgent("my-scanner/2"))
	ctx := t.Context()
	me, err := c.Me(ctx)
	if err != nil || me.Name != "Recon agent" || me.Connection != nil || me.Token.Scope != "write" {
		t.Fatal(me, err)
	}
	if h := s.Calls("GET", "/api/v1/me")[0].Header; h.Get("Authorization") != "Bearer "+fake.Token || h.Get("User-Agent") != "my-scanner/2 flawtrail-go/"+Version {
		t.Error(h)
	}
	list, err := c.Engagements(ctx, EngagementQuery{IncludeClosed: true})
	if err != nil || len(list) != 1 || list[0].Code != fake.Code || s.Calls("GET", "/api/v1/engagements")[0].Query != "includeClosed=true" {
		t.Error(list, err)
	}
	e, err := c.Engagement(ctx, fake.Engagement)
	if err != nil || e.Scope.In[0].Value != "https://api.example.com" || len(e.Scope.Out) != 1 {
		t.Error(e, err)
	}
	findings, err := c.Findings(ctx, fake.Engagement, FindingQuery{State: Triage})
	if err != nil || len(findings) != 1 || findings[0].Ref != "" {
		t.Error(findings, err)
	}
	f, err := c.Finding(ctx, "cmfinding1")
	if err != nil || f.CVSS.Score != 6.5 || f.Evidence[0].Kind != HTTP {
		t.Error(f, err)
	}
	sent, err := c.Submit(ctx, fake.Engagement, NewFinding{Title: "X", Severity: High, Description: Plain("a"), Steps: Markdown("1. b")})
	if err != nil || sent.State != Triage || sent.FindingID != "cmfinding3" {
		t.Error(sent, err)
	}
	if body := s.Calls("POST", "/api/v1/engagements")[0].JSON(); body["description"] != "a" || body["impact"] != nil || body["steps"].(map[string]any)["type"] != "doc" {
		t.Error(body)
	}
	if a, err := c.AddEvidence(ctx, "cmfinding1", EvidenceBatch{Evidence: []Evidence{{Kind: Output, Body: "x"}}, Affected: []string{"y"}}); err != nil || a.AddedEvidence != 1 || a.AddedAffected != 1 {
		t.Error(a, err)
	}
	if n, err := c.AddNote(ctx, fake.Engagement, NewNote{Body: "x"}); err != nil || n.ID != "cmnote1" {
		t.Error(n, err)
	}
	if r, err := c.Report(ctx, NewReport{Title: "x", Hint: "y"}); err != nil || r.State != ReportWaiting {
		t.Error(r, err)
	}
	if r, err := c.Reports(ctx, ReportDismissed); err != nil || len(r) != 0 {
		t.Error(r, err)
	}
	if r, err := c.Tools(ctx); err != nil || r[0].Level != "ask" {
		t.Error(r, err)
	}
	if r, err := c.UseTool(ctx, "jira_find", map[string]string{"finding": "x"}); err != nil || !strings.Contains(string(r.Answer), "PAY-81") || r.Waiting != nil {
		t.Error(r, err)
	}
	if r, err := c.UseTool(ctx, "jira_comment", nil); err != nil || r.Answer != nil || !strings.Contains(string(r.Waiting), "waiting") {
		t.Error(r, err)
	}
	if r, err := c.Requests(ctx, ""); err != nil || len(r) != 0 {
		t.Error(r, err)
	}
	// An id can't lead to another call.
	if _, err := c.Finding(ctx, "../me?x="); StatusOf(err) != 404 {
		t.Error(err)
	}
}

func TestWorkingTogether(t *testing.T) {
	s, c := setUp(t)
	ctx := t.Context()
	lead, err := c.AddLead(ctx, fake.Engagement, "/api/export takes any id")
	if err != nil || lead.ID != "cmlead1" {
		t.Fatal(lead, err)
	}
	yes := true
	if l, err := c.UpdateLead(ctx, lead.ID, LeadChange{Done: &yes, Outcome: "It checks", FindingID: "cmfinding1"}); err != nil || !l.Done || l.FindingID != "cmfinding1" {
		t.Error(l, err)
	}
	if list, err := c.Leads(ctx, fake.Engagement, LeadQuery{}); err != nil || len(list) != 0 {
		t.Error(list, err)
	}
	if list, err := c.Leads(ctx, fake.Engagement, LeadQuery{Done: true}); err != nil || len(list) != 1 || list[0].Outcome != "It checks" || list[0].Finding.Ref != "F-01" {
		t.Error(list, err)
	}

	title, none := "New", ""
	u := FindingUpdate{Revision: "one", Title: &title, CWE: &none, Affected: []string{}}
	done, err := c.UpdateFinding(ctx, "cmfinding1", u)
	if err != nil || len(done.Changed) != 3 {
		t.Fatal(done, err)
	}
	if body := string(s.Calls("PATCH", "/api/v1/findings/cmfinding1")[0].Body); body != `{"revision":"one","title":"New","cwe":"","affected":[]}` {
		t.Error(body)
	}
	_, err = c.UpdateFinding(ctx, "cmfinding1", u)
	if now, changed := Changed(err); !changed || !strings.Contains(string(now), `"title":"New"`) {
		t.Error(string(now), err)
	}
	if _, changed := Changed(errors.New("x")); changed {
		t.Error("another error says that something changed")
	}
	if m, err := c.Comment(ctx, "cmfinding1", "Tried again"); err != nil || m.Visibility != "internal" {
		t.Error(m, err)
	}
	if e, err := c.RemoveEvidence(ctx, "cmev1"); err != nil || !e.Removed {
		t.Error(e, err)
	}

	s.Happened("changed_severity", "cmfinding1", map[string]any{"from": "low", "to": "high"})
	s.Happened("commented", "cmfinding2", map[string]any{"text": "Hello"})
	all, err := c.Changes(ctx, fake.Engagement, ChangeQuery{Limit: 1})
	if err != nil || !all.More || len(all.Changes) != 1 || all.Changes[0].Details["to"] != "high" || len(all.Changes[0].Details) != 2 {
		t.Fatal(all, err)
	}
	b, err := json.Marshal(all.Changes[0])
	if err != nil || !strings.Contains(string(b), `"from":"low"`) || strings.Contains(string(b), `"text"`) {
		t.Error(string(b), err)
	}
	if all, err = c.Changes(ctx, fake.Engagement, ChangeQuery{Since: all.Next}); err != nil || all.More || all.Changes[0].Text != "Hello" || all.Changes[0].By.Name != "Aisha Rahman" {
		t.Error(all, err)
	}
	if one, err := c.FindingChanges(ctx, "cmfinding2", ChangeQuery{IncludeOwn: true}); err != nil || len(one.Changes) != 1 {
		t.Error(one, err)
	}
}

func TestLog(t *testing.T) {
	s, c := setUp(t)
	ctx := t.Context()
	start := time.Date(2026, 12, 4, 14, 0, 0, 0, time.FixedZone("", 3600))
	var entries []NewLogEntry
	for i := range 120 {
		entries = append(entries, NewLogEntry{StartedAt: start.Add(time.Duration(i) * time.Minute), Tool: fmt.Sprint("tool ", i)})
	}
	done, err := c.AddLog(ctx, fake.Engagement, entries...)
	if err != nil || done.Added != 120 || len(done.IDs) != 120 {
		t.Fatal(done, err)
	}
	if entries[0].Key != "" {
		t.Error("the caller's entries were changed")
	}
	if key, _ := s.Log()[0]["key"].(string); len(key) < 20 {
		t.Error("no key:", key)
	}
	var tools []string
	for e, err := range c.Log(ctx, fake.Engagement, LogQuery{Limit: 50}) {
		if err != nil {
			t.Fatal(err)
		}
		tools = append(tools, e.Tool)
	}
	if len(tools) != 120 || tools[0] != "tool 119" || tools[119] != "tool 0" {
		t.Error(len(tools), tools)
	}
	if n := len(s.Calls("GET", "/api/v1/engagements")); n != 3 {
		t.Error(n, "pages")
	}
	for range c.Log(ctx, fake.Engagement, LogQuery{Limit: 50}) {
		break
	}
	if n := len(s.Calls("GET", "/api/v1/engagements")); n != 4 {
		t.Error("it read on after a break:", n)
	}
	page, err := c.LogPage(ctx, fake.Engagement, LogQuery{From: start.Add(118 * time.Minute)})
	if err != nil || len(page.Entries) != 2 {
		t.Error(page, err)
	}
	end := start.Add(time.Hour)
	if f, err := c.FinishLog(ctx, fake.Engagement, done.IDs[0], LogEnd{EndedAt: &end, Outcome: "Nothing"}); err != nil || f.ID != done.IDs[0] || s.Log()[0]["outcome"] != "Nothing" {
		t.Error(f, err)
	}
	if done, err := c.AddLog(ctx, fake.Engagement); err != nil || done.Added != 0 {
		t.Error(done, err)
	}
	if _, err := c.AddLog(ctx, fake.Engagement, make([]NewLogEntry, 201)...); err == nil {
		t.Error("201 entries went out")
	}
	for _, err := range c.Log(ctx, "other", LogQuery{}) {
		if StatusOf(err) != 404 {
			t.Error(err)
		}
	}
}

func TestErrors(t *testing.T) {
	s, c := setUp(t)
	_, err := c.Finding(t.Context(), "nothing")
	var e *Error
	if !errors.As(err, &e) || e.Status != 404 || e.Message != "That finding doesn't exist or was deleted." || e.Path != "/api/v1/findings/nothing" {
		t.Errorf("%#v", err)
	}
	s.Change(func() {
		s.Before = func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"statusMessage":"Ask somebody.","message":"Something from inside"}`)
			return true
		}
	})
	if _, err := c.Me(t.Context()); !errors.As(err, &e) || e.Message != "Ask somebody." {
		t.Error(err)
	}
	s.Change(func() {
		s.Before = func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"statusMessage":"Ask rlaug first.","message":"Ask Ærlaug first."}`)
			return true
		}
	})
	if _, err := c.Me(t.Context()); !errors.As(err, &e) || e.Message != "Ask Ærlaug first." {
		t.Error(err)
	}
	s.Change(func() {
		s.Before = func(w http.ResponseWriter, _ *http.Request) bool {
			_, _ = io.WriteString(w, "<html>")
			return true
		}
	})
	if _, err := c.Me(t.Context()); err == nil || !strings.Contains(err.Error(), "doesn't answer like a Flawtrail") {
		t.Error(err)
	}
}

func TestNoRedirectWithAKey(t *testing.T) {
	s, c := setUp(t)
	other := fake.New()
	defer other.Close()
	s.Change(func() {
		s.Before = func(w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, other.URL+"/api/v1/me", http.StatusTemporaryRedirect)
			return true
		}
	})
	_, err := c.Me(t.Context())
	if StatusOf(err) != 307 || !strings.Contains(err.Error(), other.URL) {
		t.Error(err)
	}
	if len(other.Calls("GET", "/")) != 0 {
		t.Error("it went along")
	}
}

func TestLogEndSaysOnlyWhatChanges(t *testing.T) {
	at := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	for want, e := range map[string]LogEnd{
		`{}`:                                          {},
		`{"endedAt":"2026-12-04T12:00:00Z"}`:          {EndedAt: &at},
		`{"findingId":"cmfinding1"}`:                  {FindingID: "cmfinding1"},
		`{"endedAt":null,"findingId":null}`:           {NoEnd: true, NoFinding: true},
		`{"outcome":"Done","findingId":"cmfinding1"}`: {Outcome: "Done", FindingID: "cmfinding1", NoFinding: true},
	} {
		if got, err := json.Marshal(e); err != nil || string(got) != want {
			t.Error(string(got), want, err)
		}
	}
}

func TestTriesAgainOnlyWhenThatIsSafe(t *testing.T) {
	s, c := setUp(t)
	ctx := t.Context()
	var waits []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	fails := func(times, status int, after string) {
		waits = nil
		s.Change(func() {
			s.Before = func(w http.ResponseWriter, _ *http.Request) bool {
				if times--; times < 0 {
					return false
				}
				if after != "" {
					w.Header().Set("Retry-After", after)
				}
				fake.No(w, status, "Busy")
				return true
			}
		})
	}
	fails(2, 503, "")
	if _, err := c.Me(ctx); err != nil || len(waits) != 2 || waits[0] < 500*time.Millisecond {
		t.Error(err, waits)
	}
	fails(9, 503, "")
	if _, err := c.Me(ctx); StatusOf(err) != 503 || len(waits) != 3 {
		t.Error(err, waits)
	}
	fails(1, 429, "7")
	if _, err := c.AddNote(ctx, fake.Engagement, NewNote{Body: "x"}); err != nil || len(waits) != 1 || waits[0] != 7*time.Second {
		t.Error(err, waits)
	}
	// Waiting past the end that the caller set is no use.
	fails(1, 429, "20")
	short, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := c.Me(short); StatusOf(err) != 429 || len(waits) != 0 {
		t.Error(err, waits)
	}
	// An older Flawtrail doesn't say how long.
	fails(1, 429, "")
	if _, err := c.Me(ctx); err != nil || len(waits) != 1 || waits[0] < 500*time.Millisecond {
		t.Error(err, waits)
	}
	fails(1, 429, "120")
	var e *Error
	if _, err := c.Me(ctx); !errors.As(err, &e) || e.RetryAfter != 2*time.Minute || len(waits) != 0 {
		t.Error(err, waits)
	}
	// It may have been written down already.
	fails(1, 502, "")
	if _, err := c.AddNote(ctx, fake.Engagement, NewNote{Body: "x"}); StatusOf(err) != 502 {
		t.Error(err)
	}
	fails(1, 502, "")
	if _, err := c.Submit(ctx, fake.Engagement, NewFinding{Title: "x", Fingerprint: "f", Evidence: []Evidence{{Kind: Output, Body: "x"}}}); StatusOf(err) != 502 {
		t.Error(err)
	}
	fails(1, 502, "")
	if _, err := c.Submit(ctx, fake.Engagement, NewFinding{Title: "x", Fingerprint: "f"}); err != nil {
		t.Error(err)
	}
	fails(1, 502, "")
	if _, err := c.AddLog(ctx, fake.Engagement, NewLogEntry{StartedAt: time.Now(), Tool: "x"}); err != nil {
		t.Error(err)
	}
	fails(1, 400, "")
	if _, err := c.Me(ctx); StatusOf(err) != 400 || len(waits) != 0 {
		t.Error(err)
	}
}

func TestNoNetwork(t *testing.T) {
	s, c := setUp(t)
	s.Close()
	tries := 0
	c.sleep = func(context.Context, time.Duration) error { tries++; return nil }
	_, err := c.AddNote(t.Context(), fake.Engagement, NewNote{Body: "x"})
	var lost *Unreachable
	if !errors.As(err, &lost) || !lost.NotSent() || tries != 3 || !strings.HasPrefix(err.Error(), "can't reach http://localhost:") {
		t.Error(err, tries)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Me(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

type renewing struct{ given []string }

func (r *renewing) Token(_ context.Context, refused string) (string, error) {
	r.given = append(r.given, refused)
	if refused == "old" {
		return fake.Token, nil
	}
	if refused != "" {
		return refused, nil
	}
	return "old", nil
}

func TestRenewsOnce(t *testing.T) {
	r := &renewing{}
	s, c := setUp(t, WithTokenSource(r))
	if _, err := c.AddNote(t.Context(), fake.Engagement, NewNote{Body: "x"}); err != nil {
		t.Error(err)
	}
	if len(r.given) != 2 || r.given[1] != "old" || len(s.Calls("POST", "/api/v1/engagements")) != 2 {
		t.Error(r.given)
	}
	s.Change(func() {
		s.Before = func(w http.ResponseWriter, _ *http.Request) bool { fake.No(w, 401, "No"); return true }
	})
	r.given = nil
	if _, err := c.Me(t.Context()); StatusOf(err) != 401 || len(r.given) != 2 {
		t.Error(err, r.given)
	}
}

func TestUpload(t *testing.T) {
	s, c := setUp(t)
	const png = "\x89PNG\r\n\x1a\nxyz"
	u, err := c.Upload(t.Context(), strings.NewReader(png), int64(len(png)))
	if err != nil || u.Kind != Image || u.FileID != "cmfile11" {
		t.Fatal(u, err)
	}
	put := s.Calls("PUT", "/api/uploads")
	if len(put) != 1 || string(put[0].Body) != png || put[0].Header.Get("Authorization") != "Bearer pass" {
		t.Error("the file went elsewhere, or with the key")
	}
	if _, err := c.Upload(t.Context(), iotest.ErrReader(errors.New("the disk is broken")), 0); err == nil || !strings.Contains(err.Error(), "the disk is broken") || StatusOf(err) != 0 {
		t.Error(err)
	}
}

func TestThemes(t *testing.T) {
	s, c := setUp(t)
	ctx := t.Context()
	made, err := c.CreateTheme(ctx, NewTheme{Files: map[string]*string{
		"theme.json":        new(`{"name": "Kelpie Pay", "assets": [{"id": "body", "file": "assets/body.woff2"}]}`),
		"styles.css":        new("p { color: red }"),
		"assets/body.woff2": new("d09GMiBhIGZvbnQ="),
	}})
	if err != nil || made.Name != "Kelpie Pay" || !made.Works || made.URL == "" {
		t.Fatal(made, err)
	}
	if _, err := c.CreateTheme(ctx, NewTheme{Files: map[string]*string{"theme.json": new(`{"name": "Kelpie Pay"}`)}}); SameName(err) != made.ThemeID {
		t.Error(err)
	}
	if list, err := c.Themes(ctx); err != nil || len(list) != 1 || list[0].Published != nil {
		t.Error(list, err)
	}
	read, err := c.Theme(ctx, made.ThemeID, ThemeQuery{Files: []string{"styles.css"}})
	if err != nil || len(read.Files) != 1 || read.Name != "Kelpie Pay" || read.Revision != made.Revision || len(read.Assets) != 1 {
		t.Fatal(read, err)
	}
	if font, err := c.ThemeAsset(ctx, made.ThemeID, read.Assets[0].ID); err != nil || string(font) != "wOF2 a font" {
		t.Error(string(font), err)
	}
	if picture, err := c.ThemePreview(ctx, made.ThemeID, ThemePreviewQuery{Findings: 50, From: 13}); err != nil || !strings.HasPrefix(string(picture), "\x89PNG") {
		t.Error(err)
	}
	if q := s.Calls("GET", "/api/v1/themes/"+made.ThemeID+"/preview")[0].Query; q != "findings=50&from=13" {
		t.Error(q)
	}
	if raw, err := c.ThemeExport(ctx, made.ThemeID); err != nil || !strings.Contains(string(raw), "flawtrail-theme") {
		t.Error(string(raw), err)
	}
	if r, err := c.ThemeReference(ctx, ThemeReferenceQuery{Topic: "files"}); err != nil || r.Topic != "files" || r.Text == "" {
		t.Error(r, err)
	}

	wrong, err := c.UpdateTheme(ctx, made.ThemeID, ThemeUpdate{Revision: made.Revision, Files: map[string]*string{"styles.css": nil, "templates/cover.vue": new("<broken />")}})
	if err != nil || wrong.Works || len(wrong.Issues) != 1 || wrong.Issues[0].String() != "templates/cover.vue:1:1: There is no component called broken." || len(wrong.Changed) != 2 {
		t.Error(wrong, err)
	}
	_, err = c.UpdateTheme(ctx, made.ThemeID, ThemeUpdate{Revision: made.Revision, Files: map[string]*string{"styles.css": new("p { color: blue }")}})
	if now, changed := ThemeNow(err); !changed || now.Revision != wrong.Revision || len(now.ChangedFiles) != 2 {
		t.Error(now, err)
	}
	if checked, err := c.CheckTheme(ctx, ThemeCheck{ThemeID: made.ThemeID, Files: map[string]*string{"templates/cover.vue": nil}}); err != nil || !checked.Works {
		t.Error(checked, err)
	}
	if _, err := c.CheckTheme(ctx, ThemeCheck{Files: map[string]*string{"theme.json": new("{")}}); len(ThemeIssues(err)) != 2 {
		t.Error(err)
	}
	if _, changed := ThemeNow(errors.New("other")); changed || SameName(nil) != "" || ThemeIssues(nil) != nil {
		t.Error("an error that isn't about it")
	}

	if _, err := c.UploadForTheme(ctx, strings.NewReader("wOF2"), 4); err != nil {
		t.Error(err)
	}
	if body := string(s.Calls("POST", "/api/v1/uploads")[0].Body); body != `{"for":"theme"}` {
		t.Error(body)
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

func TestImportScan(t *testing.T) {
	s, c := setUp(t)
	content := "{\"a\": \"b\\n\"}\r\n\t\x01 ÆØÅ 🙂 \xff" + strings.Repeat("0123456789", 200_000)
	done, err := c.ImportScan(t.Context(), fake.Engagement, Scan{FileName: "scan.jsonl", Content: iotest.OneByteReader(strings.NewReader(content)), Tool: Nuclei, IncludeInformational: true})
	if err != nil || done.Created != 2 {
		t.Fatal(done, err)
	}
	body := s.Calls("POST", "/api/v1/engagements")[0].JSON()
	if body["content"] != strings.Replace(content, "\xff", "\ufffd", 1) || body["fileName"] != "scan.jsonl" || body["tool"] != "nuclei" || body["includeInformational"] != true {
		t.Error("it came out as something else")
	}
	if _, err := c.ImportScan(t.Context(), fake.Engagement, Scan{FileName: "x", Content: iotest.ErrReader(errors.New("the disk is broken"))}); err == nil || !strings.Contains(err.Error(), "the disk is broken") {
		t.Error(err)
	}
	if _, err := c.ImportScan(t.Context(), fake.Engagement, Scan{FileName: "x"}); err == nil {
		t.Error("a scan without content went out")
	}
	if _, err := c.ImportScan(t.Context(), fake.Engagement, Scan{FileName: "x", Content: io.LimitReader(endless{}, maxFile+1)}); err == nil || !strings.Contains(err.Error(), "larger than 25 MB") {
		t.Error(err)
	}
	// Refused before it was read: all of it goes again, also what can only be read once.
	var once sync.Once
	s.Change(func() {
		s.Before = func(w http.ResponseWriter, _ *http.Request) (refused bool) {
			once.Do(func() { fake.No(w, 429, "Too many"); refused = true })
			return refused
		}
	})
	if _, err := c.ImportScan(t.Context(), fake.Engagement, Scan{FileName: "x", Content: iotest.OneByteReader(strings.NewReader("abc"))}); err != nil {
		t.Error(err)
	}
	calls := s.Calls("POST", "/api/v1/engagements")
	if calls[len(calls)-1].JSON()["content"] != "abc" {
		t.Error("the second time something was missing")
	}
}

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"Some **bold**, *italic*, _this_ and `a*b`.":                                   `[{"type":"paragraph","content":[{"type":"text","text":"Some "},{"type":"text","text":"bold","marks":[{"type":"bold"}]},{"type":"text","text":", "},{"type":"text","text":"italic","marks":[{"type":"italic"}]},{"type":"text","text":", "},{"type":"text","text":"this","marks":[{"type":"italic"}]},{"type":"text","text":" and "},{"type":"text","text":"a*b","marks":[{"type":"code"}]},{"type":"text","text":"."}]}]`,
		"snake_case_name and 2 * 3 * 4, \\*so\\*":                                      `[{"type":"paragraph","content":[{"type":"text","text":"snake_case_name and 2 * 3 * 4, *so*"}]}]`,
		"***both*** ~~gone~~":                                                          `[{"type":"paragraph","content":[{"type":"text","text":"both","marks":[{"type":"italic"},{"type":"bold"}]},{"type":"text","text":" "},{"type":"text","text":"gone","marks":[{"type":"strike"}]}]}]`,
		"[docs](https://a.example/x_(y)) [b](file.md) ![p](x.png) <https://b.example>": `[{"type":"paragraph","content":[{"type":"text","text":"docs","marks":[{"type":"link","attrs":{"href":"https://a.example/x_(y)"}}]},{"type":"text","text":" "},{"type":"text","text":"b"},{"type":"text","text":" "},{"type":"text","text":"p"},{"type":"text","text":" "},{"type":"text","text":"https://b.example","marks":[{"type":"link","attrs":{"href":"https://b.example"}}]}]}]`,
		"[x](javascript:alert(1))":                                                     `[{"type":"paragraph","content":[{"type":"text","text":"x"}]}]`,
		"a\nb  \nc\n\nd":                                                               `[{"type":"paragraph","content":[{"type":"text","text":"a b"},{"type":"hardBreak"},{"type":"text","text":"c"}]},{"type":"paragraph","content":[{"type":"text","text":"d"}]}]`,
		"## Head ##\n---\n> q\n> r":                                                    `[{"type":"heading","attrs":{"level":2},"content":[{"type":"text","text":"Head"}]},{"type":"horizontalRule"},{"type":"blockquote","content":[{"type":"paragraph","content":[{"type":"text","text":"q r"}]}]}]`,
		"1. a\n2. b\n   more\n   - c\n   - d\n\n3. e":                                  `[{"type":"orderedList","content":[{"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"a"}]}]},{"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"b more"}]},{"type":"bulletList","content":[{"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"c"}]}]},{"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"d"}]}]}]}]},{"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"e"}]}]}]}]`,
		"3. a\n- b": `[{"type":"orderedList","attrs":{"start":3},"content":[{"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"a"}]}]}]},{"type":"bulletList","content":[{"type":"listItem","content":[{"type":"paragraph","content":[{"type":"text","text":"b"}]}]}]}]`,
		"```HTTP\nGET / HTTP/1.1\n\n  x\n```\nafter": `[{"type":"codeBlock","attrs":{"language":"http"},"content":[{"type":"text","text":"GET / HTTP/1.1\n\n  x"}]},{"type":"paragraph","content":[{"type":"text","text":"after"}]}]`,
		"| a | b |\n|---|:-:|\n| 1 \\| 2 |\nend":     `[{"type":"table","content":[{"type":"tableRow","content":[{"type":"tableHeader","content":[{"type":"paragraph","content":[{"type":"text","text":"a"}]}]},{"type":"tableHeader","content":[{"type":"paragraph","content":[{"type":"text","text":"b"}]}]}]},{"type":"tableRow","content":[{"type":"tableCell","content":[{"type":"paragraph","content":[{"type":"text","text":"1 | 2"}]}]},{"type":"tableCell","content":[{"type":"paragraph"}]}]}]},{"type":"paragraph","content":[{"type":"text","text":"end"}]}]`,
	} {
		b, err := json.Marshal(Markdown(in))
		got := strings.TrimSuffix(strings.TrimPrefix(string(b), `{"type":"doc","content":`), "}")
		if err != nil || got != want {
			t.Errorf("%q\n got %s\nwant %s", in, got, want)
		}
	}
	if !Markdown(" \n").IsZero() || !Plain(" ").IsZero() || Plain("x").IsZero() {
		t.Error("what is empty isn't")
	}
	for _, hard := range []string{strings.Repeat(">  ", 100_000), strings.Repeat("`", 5_000) + "\nx\n" + strings.Repeat("`", 5_000), "\v>&", "**", "*", "_", "`", "[", "![", "<", "~~", "\\", "```", "- ", "1. ", "|\n-", "> ", "**a", "a\\", "``a`", "- a\n  - b\n    - c\n- d", "  - a\n- b\n  1. c"} {
		if b, err := json.Marshal(Markdown(hard)); err != nil {
			t.Error(hard, string(b), err)
		}
	}
}

func FuzzMarkdown(f *testing.F) {
	f.Add("- a\n  - b\n\n1. c **d** `e`\n| a |\n|-|")
	f.Fuzz(func(t *testing.T, s string) {
		if _, err := json.Marshal(Markdown(s)); err != nil {
			t.Error(err)
		}
	})
}
