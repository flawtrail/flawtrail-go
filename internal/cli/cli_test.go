package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/fake"
)

// person is somebody at a terminal, or a script, with a home and a folder of their own.
type person struct {
	t    *testing.T
	s    *fake.Server
	home string
	dir  string
	vars map[string]string
	in   string
	now  time.Time
	// tty is whether they are at a terminal.
	tty bool
	// browser goes to an address. Nil: an ordinary one.
	browser func(address string)
}

func somebody(t *testing.T) *person {
	t.Helper()
	keyring.MockInit()
	s := fake.New()
	t.Cleanup(s.Close)
	return &person{t: t, s: s, home: t.TempDir(), dir: t.TempDir(), vars: map[string]string{}, now: time.Now()}
}

func (p *person) run(args ...string) (int, string, string) {
	p.t.Helper()
	var out, errOut bytes.Buffer
	a := &app{
		in: strings.NewReader(p.in), out: &out, err: &errOut, dir: p.dir, now: func() time.Time { return p.now }, options: []flawtrail.Option{flawtrail.WithRetries(0)}, terminal: [3]bool{p.tty, p.tty, p.tty},
		env: func(name string) string {
			if name == "FLAWTRAIL_HOME" {
				return p.home
			}
			return p.vars[name]
		},
		open: func(address string) error {
			if p.browser != nil {
				go p.browser(address)
				return nil
			}
			go func() {
				if res, err := http.Get(address); err == nil {
					_ = res.Body.Close()
				}
			}()
			return nil
		},
	}
	code := a.run(p.t.Context(), args)
	return code, out.String(), errOut.String()
}

// ok runs something that has to work.
func (p *person) ok(args ...string) string {
	p.t.Helper()
	code, out, err := p.run(args...)
	if code != 0 {
		p.t.Fatalf("%v ended with %d: %s%s", args, code, out, err)
	}
	return out
}

// no runs something that has to fail, with a code and words.
func (p *person) no(code int, words string, args ...string) {
	p.t.Helper()
	got, out, err := p.run(args...)
	if got != code || !strings.Contains(out+err, words) {
		p.t.Errorf("%v ended with %d and not %d, without %q: %s%s", args, got, code, words, out, err)
	}
}

func has(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("no %q in:\n%s", p, text)
		}
	}
}

func (p *person) write(name, text string) string {
	p.t.Helper()
	path := filepath.Join(p.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		p.t.Fatal(err)
	}
	return path
}

func TestLoginStatusLogout(t *testing.T) {
	p := somebody(t)
	p.no(exitSignIn, "Run: flawtrail login https://", "status")
	p.no(exitUsage, "Say where", "login")
	has(t, p.ok("login", p.s.URL+"/engagements"), "You are signed in to "+p.s.URL+" as Aisha Rahman", "waits in triage")
	has(t, p.ok("status"), "Aisha Rahman, with Flawtrail command line", "only what you chose", "or when you end it", "PT-26-014", "2026-12-01 to 2026-12-18")
	config, _ := os.ReadFile(filepath.Join(p.home, "config.json"))
	if strings.Contains(string(config), "mca_") || strings.Contains(string(config), "mcr_") {
		t.Error("the keys are in the settings")
	}
	// Again, with more. The connection from before ends.
	has(t, p.ok("login", "--direct"), "writes in your name")
	if p.s.Open() != 1 {
		t.Error(p.s.Open(), "connections")
	}
	p.s.Change(func() { p.s.Gives = "read submit" })
	has(t, p.ok("login", "--direct"), "You didn't choose Write in my name")
	p.s.Change(func() { p.s.Gives = "read" })
	has(t, p.ok("login", "--read-only"), "may read, and send nothing")

	has(t, p.ok("logout"), "signed out")
	if p.s.Open() != 0 {
		t.Error("the connection goes on")
	}
	p.no(exitSignIn, "Run: flawtrail login", "status")
	p.no(exitSignIn, "aren't signed in", "logout")

	p.s.Change(func() { p.s.Refuse = true })
	p.no(exitNotAllowed, "Don't allow", "login")
}

func TestLogoutWithoutANetwork(t *testing.T) {
	p := somebody(t)
	p.ok("login", p.s.URL)
	p.s.Close()
	p.no(exitUnreachable, "Connected apps", "logout")
	p.no(exitSignIn, "Run: flawtrail login", "engagements")
}

func TestServersByName(t *testing.T) {
	p := somebody(t)
	lab := fake.New()
	defer lab.Close()
	p.ok("login", p.s.URL)
	p.ok("login", lab.URL, "--server", "Lab")
	p.no(exitUsage, "already the name of", "login", p.s.URL, "--server", "lab")
	p.no(exitUsage, "can't be the name", "login", p.s.URL, "--server", "../x")
	has(t, p.ok("status"), lab.URL+" (lab)")
	name := strings.TrimPrefix(p.s.URL, "http://")
	has(t, p.ok("status", "--server", name), p.s.URL)
	p.vars["FLAWTRAIL_SERVER"] = name
	has(t, p.ok("status"), p.s.URL)
	has(t, p.ok("status", "--server", "lab"), lab.URL)
	p.no(exitSignIn, "You have lab, "+name, "status", "--server", "other")
	delete(p.vars, "FLAWTRAIL_SERVER")
	// The folder knows its server.
	p.ok("use", fake.Code, "--server", name)
	has(t, p.ok("status"), p.s.URL)
}

func TestOwnCertificateAuthority(t *testing.T) {
	p := somebody(t)
	p.s.Close()
	var authority []byte
	p.s, authority = fake.NewTLS()
	defer p.s.Close()
	p.tty = true
	p.no(exitUnreachable, "authority this computer doesn't know", "login", p.s.URL)
	p.no(exitUsage, "no certificates in it", "login", p.s.URL, "--ca-file", p.write("wrong.pem", "x"))
	// The browser of the test trusts nothing, so the address is pasted.
	client := p.s.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p.browser = func(address string) {
		res, err := client.Get(address)
		if err != nil {
			t.Error(err)
			return
		}
		_ = res.Body.Close()
		if back, err := http.Get(res.Header.Get("Location")); err == nil {
			_ = back.Body.Close()
		}
	}
	p.ok("login", p.s.URL, "--ca-file", p.write("ca.pem", string(authority)))
	// It is remembered with the server.
	has(t, p.ok("status"), "Aisha Rahman")
	has(t, p.ok("logout"), "signed out")
}

func TestTokenInCI(t *testing.T) {
	p := somebody(t)
	p.vars["FLAWTRAIL_TOKEN"] = fake.Token
	p.no(exitUsage, "goes nowhere else", "status")
	p.vars["FLAWTRAIL_URL"] = p.s.URL
	has(t, p.ok("status"), "Recon agent, an agent", "waits in triage")
	// Somebody's own key skips triage, and an agent that finds one has to see that.
	p.s.Change(func() {
		p.s.Before = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/api/v1/me" {
				return false
			}
			_, _ = io.WriteString(w, `{"id":"cmperson1","name":"Aisha Rahman","kind":"human","token":{"id":"cmtoken1","scope":"write","may":["findings"]},"connection":null}`)
			return true
		}
	})
	has(t, p.ok("status"), "Aisha Rahman, with an API key", "This tool writes in your name")
	p.s.Change(func() { p.s.Before = nil })
	p.no(exitUsage, "nothing to sign out of", "logout")
	p.vars["FLAWTRAIL_TOKEN"] = "sk_wrong"
	p.no(exitSignIn, "token that works", "status")
	p.vars["FLAWTRAIL_TOKEN"] = fake.ReadOnly
	p.vars["FLAWTRAIL_ENGAGEMENT"] = "pt-26-014"
	p.no(exitNotAllowed, "read-only", "note", "x")
	delete(p.vars, "FLAWTRAIL_TOKEN")
	p.no(exitSignIn, "aren't signed in to "+p.s.URL, "status")
	p.vars["FLAWTRAIL_URL"] = "http://pentest.example.com"
	p.no(exitUsage, "only go over https", "status")
}

func TestWithoutAPasswordStore(t *testing.T) {
	p := somebody(t)
	keyring.MockInitWithError(keyring.ErrUnsupportedPlatform)
	defer keyring.MockInit()
	p.no(exitWrong, "--plain-file", "login", p.s.URL)
	if len(p.s.Calls("GET", "/oauth/authorize")) != 0 {
		t.Error("the browser opened for nothing")
	}
	p.ok("login", p.s.URL, "--plain-file")
	p.ok("status")
	files, _ := filepath.Glob(filepath.Join(p.home, "keys-*.json"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	p.ok("logout")
	if files, _ := filepath.Glob(filepath.Join(p.home, "keys-*.json")); len(files) != 0 {
		t.Error("the keys are still there")
	}
}

func signedIn(t *testing.T) *person {
	p := somebody(t)
	p.vars["FLAWTRAIL_URL"], p.vars["FLAWTRAIL_TOKEN"] = p.s.URL, fake.Token
	return p
}

func TestUse(t *testing.T) {
	p := signedIn(t)
	p.no(exitUsage, "flawtrail use PT-26-014", "findings")
	p.no(exitNotFound, "Open are PT-26-014", "use", "PT-99-001")
	has(t, p.ok("use", "pt-26-014", "--source", "198.51.100.7"), "In scope", "https://api.example.com", "Out of scope", "mail.example.com (Run by others)")
	b, _ := os.ReadFile(filepath.Join(p.dir, ".flawtrail"))
	if string(b) != "{\n  \"engagement\": \"cmengagement1\",\n  \"code\": \"PT-26-014\",\n  \"source\": \"198.51.100.7\"\n}\n" {
		t.Error(string(b))
	}
	// Below it, too.
	p.write("notes/x", "")
	p.dir = filepath.Join(p.dir, "notes")
	has(t, p.ok("use"), "PT-26-014, Payment API")
	has(t, p.ok("engagements"), "PT-26-014  Payment API")
}

func TestFindings(t *testing.T) {
	p := signedIn(t)
	p.ok("use", fake.Code)
	out := p.ok("findings")
	has(t, out, "F-01", "high", "in review", "cmfinding2", "[31mred[0m")
	if strings.Contains(out, "\x1b") {
		t.Error("a title can write to the terminal")
	}
	if out := p.ok("findings", "--severity", "HIGH"); strings.Contains(out, "cmfinding2") {
		t.Error(out)
	}
	if out := p.ok("findings", "--state", "triage", "--json"); !strings.Contains(out, `\u001b[31mred`) || strings.Contains(out, "F-01") {
		t.Error(out)
	}
	p.no(exitUsage, "--state is one of triage, draft", "findings", "--state", "new")
	for _, ref := range []string{"F-01", "f1", "PT-26-014-F01", "cmfinding1"} {
		has(t, p.ok("finding", ref), "F-01  Any customer", "6.5, CVSS:3.1", "GET /api/orders/{id}", "It checks **who** you are.", "/engagements/cmengagement1/findings/cmfinding1")
	}
	p.no(exitNotFound, "no finding F-09", "finding", "F-09")
	p.no(exitNotFound, "doesn't exist", "finding", "cmother")
	var f flawtrail.Finding
	if err := json.Unmarshal([]byte(p.ok("finding", "F-01", "--json")), &f); err != nil || f.ID != "cmfinding1" {
		t.Error(err, f)
	}
}

const example = `---
title: "[High] Any customer can read another customer's orders" # a remark
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
cwe: 639
system: PAY
affected:
  - GET /api/v2/orders/{id}
  - "https://api.example.com/x, y"
references: [https://owasp.org/API-Security/, 'https://b.example']
tags: [api]
---

## Description
The API checks **who** you are.

### More
Also in the app. <!-- not this -->

## Steps to reproduce
1. Sign in.
2. Open an order:

![The order of customer B](shots/order%201.png)

## Timeline
Found on Monday.

## Evidence

### The order of customer B

` + "```http\nGET /api/v2/orders/1 HTTP/1.1\nHost: api.example.com\n```\n\nResponse:\n\n```\nHTTP/1.1 200 OK\n\n{\"password\": \"hunter2\"}\n```" + `

[Letter](letter.pdf)

Some remark.

## Internal evidence

` + "```\n## not a heading\n```\n"

func TestNew(t *testing.T) {
	p := signedIn(t)
	p.ok("use", fake.Code)
	p.write("shots/order 1.png", "\x89PNG\r\n\x1a\nxyz")
	p.write("letter.pdf", "%PDF-1.7")
	p.write("finding.md", example)
	code, out, said := p.run("new", "finding.md", "--cwe", "284", "--evidence", "finding.md")
	if code != 0 {
		t.Fatal(out, said)
	}
	has(t, out, "Submitted to the triage queue", "/engagements/cmengagement1/triage")
	has(t, said, "it seems to have a password in it")
	body := p.s.Calls("POST", "/api/v1/engagements/cmengagement1/findings")[0].JSON()
	if body["title"] != "Any customer can read another customer's orders" || body["severity"] != "high" || body["cwe"] != "284" || body["system"] != "PAY" || body["cvssVector"] != "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" {
		t.Error(body)
	}
	if fmt.Sprint(body["affected"]) != "[GET /api/v2/orders/{id} https://api.example.com/x, y]" || fmt.Sprint(body["references"]) != "[https://owasp.org/API-Security/ https://b.example]" {
		t.Error(body["affected"], body["references"])
	}
	text, _ := json.Marshal(body["description"])
	has(t, string(text), "who", "Also in the app.", "Timeline", "Found on Monday.")
	if strings.Contains(string(text), "not this") {
		t.Error("a comment came along")
	}
	text, _ = json.Marshal(body["steps"])
	has(t, string(text), "See the evidence: The order of customer B")
	var got []string
	for _, e := range body["evidence"].([]any) {
		m := e.(map[string]any)
		got = append(got, fmt.Sprint(m["kind"], "|", m["caption"], "|", m["fileId"], "|", m["internal"]))
	}
	want := []string{"image|The order of customer B|cmfile11|<nil>", "http|The order of customer B|<nil>|<nil>", "file|Letter|cmfile8|<nil>", "note|<nil>|<nil>|<nil>", "text|<nil>|<nil>|true", "text|<nil>|<nil>|<nil>"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s\n\nnot\n\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	http := body["evidence"].([]any)[1].(map[string]any)
	if !strings.HasPrefix(http["request"].(string), "GET /api") || !strings.HasPrefix(http["response"].(string), "HTTP/1.1 200") {
		t.Error(http)
	}
}

func TestNewFromFlags(t *testing.T) {
	p := signedIn(t)
	p.vars["FLAWTRAIL_ENGAGEMENT"] = fake.Engagement
	p.ok("new", "--title", "X", "--severity", "low", "--description", "a **b**", "--affected", "x", "--affected", "y", "--field", "team=Pay")
	body := p.s.Calls("POST", "/api/v1/engagements/cmengagement1/findings")[0].JSON()
	if body["severity"] != "low" || fmt.Sprint(body["affected"]) != "[x y]" || fmt.Sprint(body["fields"]) != "map[team:Pay]" || body["impact"] != nil {
		t.Error(body)
	}
	p.no(exitUsage, "--severity is one of critical", "new", "--title", "X", "--severity", "awful")
	p.no(exitUsage, "no terminal here", "new")
	p.no(exitUsage, "no file nothing.md", "new", "nothing.md")
	p.in = "## Impact\nx"
	p.no(exitUsage, "no title", "new", "-")
	p.in = "# Title here\n\n**Severity:** Critical · **CWE:** 79\n\nSome text.\n\n**Impact:** Much.\n"
	p.ok("new", "-")
	body = p.s.Calls("POST", "/api/v1/engagements/cmengagement1/findings")[1].JSON()
	if body["title"] != "Title here" || body["severity"] != "critical" || body["cwe"] != "79" || body["impact"] == nil {
		t.Error(body)
	}
	n := len(p.s.Calls("POST", "/"))
	has(t, p.ok("new", "--title", "X", "--dry-run"), `"title": "X"`)
	if len(p.s.Calls("POST", "/")) != n {
		t.Error("a dry run sent something")
	}
}

func TestEvidenceAdd(t *testing.T) {
	p := signedIn(t)
	p.ok("use", fake.Code)
	var files []string
	for i := range 12 {
		files = append(files, p.write(fmt.Sprintf("%d.txt", i), "x"))
	}
	has(t, p.ok(append([]string{"evidence", "add", "F-01"}, files...)...), "12 pieces of evidence added")
	if n := len(p.s.Calls("POST", "/api/v1/findings/cmfinding1/evidence")); n != 2 {
		t.Error(n, "calls")
	}
	p.in = "\xff\xfeo\x00p\x00e\x00n\x00"
	p.ok("evidence", "add", "F-01", "-", "--caption", "Ports", "--internal")
	calls := p.s.Calls("POST", "/api/v1/findings/cmfinding1/evidence")
	if got := fmt.Sprint(calls[2].JSON()["evidence"]); got != "[map[body:open caption:Ports internal:true kind:text]]" {
		t.Error(got)
	}
	p.no(exitUsage, "can't be proof", "evidence", "add", "F-01", p.write("x.bin", "MZ\x00\x01"))
	p.no(exitUsage, "is empty", "evidence", "add", "F-01", p.write("empty", ""))
	p.no(exitUsage, "65,536", "evidence", "add", "F-01", p.write("long.txt", strings.Repeat("x", 70_000)))
}

func TestImportAndNote(t *testing.T) {
	p := signedIn(t)
	p.ok("use", fake.Code)
	p.in = `{"template-id":"x"}`
	has(t, p.ok("import", "-", p.write("scan.jsonl", "\xff\xfe{\x00}\x00"), "--name", "piped.jsonl"), "piped.jsonl", "scan.jsonl", "nuclei", "waits in triage")
	calls := p.s.Calls("POST", "/api/v1/engagements/cmengagement1/imports")
	if calls[0].JSON()["content"] != p.in || calls[1].JSON()["content"] != "{}" {
		t.Error("the content changed on its way")
	}
	p.no(exitUsage, "no file other", "import", "scan.jsonl", "other")
	if n := len(p.s.Calls("POST", "/api/v1/engagements/cmengagement1/imports")); n != 2 {
		t.Error("it began before it knew all files")
	}
	p.ok("note", "Two", "words", "--finding", "F-01")
	if got := p.s.Calls("POST", "/api/v1/engagements/cmengagement1/notes")[0].JSON(); got["body"] != "Two words" || got["findingId"] != "cmfinding1" {
		t.Error(got)
	}
	p.in = "from a file\r\n"
	p.ok("note")
	if got := p.s.Calls("POST", "/api/v1/engagements/cmengagement1/notes")[1].JSON(); got["body"] != "from a file" {
		t.Error(got)
	}
	p.in = " "
	p.no(exitUsage, "empty", "note", "-")
}

func TestLogCommands(t *testing.T) {
	p := signedIn(t)
	p.ok("use", fake.Code, "--source", "198.51.100.7")
	p.now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	p.ok("log", "add", "--tool", "Burp Suite", "--target", "https://app.example/x", "--description", "password=hunter2", "--tag", "web", "--finding", "F-01")
	out := p.ok("log", "add", "--tool", "Responder", "--start", "2026-12-04T09:00:00Z", "--running", "--json")
	var done flawtrail.Logged
	if err := json.Unmarshal([]byte(out), &done); err != nil || len(done.IDs) != 1 {
		t.Fatal(out, err)
	}
	first := p.s.Log()[0]
	if first["description"] != "password=…" || first["source"] != "198.51.100.7" || first["endedAt"] != first["startedAt"] || first["findingId"] != "cmfinding1" || p.s.Log()[1]["endedAt"] != nil {
		t.Error(p.s.Log())
	}
	has(t, p.ok("log"), "Burp Suite", "Recon agent", "no end")
	if out := p.ok("log", "--search", "burp"); strings.Contains(out, "Responder") {
		t.Error(out)
	}
	has(t, p.ok("log", "--limit", "1"), "These are the newest 1")
	has(t, p.ok("log", "--from", "2026-12-05", "--to", "2026-12-06T00:00:00Z"), "Nothing in the log")

	at := "2026-12-04T12:05:00Z"
	has(t, p.ok("log", "at", at), "We were working then", "One entry within 15 minutes of it. Compare it")
	has(t, p.ok("log", "at", at, "--target", "app.example"), "Yes, this looks like us", "One entry about that address")
	p.no(exitNothing, "but not on that address", "log", "at", at, "--target", "10.0.0.1")
	p.no(exitMaybe, "Nothing starts or ends within 5 minutes of it, but something started in the 8 hours before", "log", "at", "2026-12-04T10:00:00Z", "--around", "5m")
	p.no(exitNothing, "ask the team before you say no", "log", "at", "2026-12-03", "14:05", "--zone", "Europe/Oslo")
	p.no(exitUsage, "isn't a time zone", "log", "at", "14:05", "--zone", "Oslo")
	p.no(exitUsage, "isn't a time", "log", "at", "noon")
	p.no(exitUsage, `2026-12-04 23:58 is still to come. Write the day too, such as "2026-12-03 23:58"`, "log", "at", "23:58", "--zone", "UTC")

	has(t, p.ok("log", "end", done.IDs[0], "--outcome", "Two hashes"), "has an end")
	if p.s.Log()[1]["outcome"] != "Two hashes" {
		t.Error(p.s.Log()[1])
	}
	// A finding that was made later.
	p.ok("log", "add", "--tool", "ffuf", "--start", "2026-12-04T10:00:00Z", "--running")
	has(t, p.ok("log", "link", "last", "F-01"), "linked to F-01")
	if p.s.Log()[0]["findingId"] != "cmfinding1" || p.s.Log()[2]["endedAt"] != nil {
		t.Error(p.s.Log())
	}
	has(t, p.ok("log", "end", "last", "--finding", "F-01"), "has an end")
	if e := p.s.Log()[2]; e["findingId"] != "cmfinding1" || e["endedAt"] == nil {
		t.Error(e)
	}
	has(t, p.ok("log", "--search", "ffuf"), "F-01")
	has(t, p.ok("log", "link", p.s.Log()[2]["id"].(string), "--remove"), "linked to no finding")
	if id, sent := p.s.Log()[2]["findingId"]; !sent || id != nil {
		t.Error(id)
	}
	p.no(exitNotFound, "without an end", "log", "end", "last")
	p.no(exitNotFound, "no finding F-99", "log", "link", "last", "F-99")
	p.no(exitUsage, "which finding", "log", "link", "last")
	p.no(exitUsage, "--tool", "log", "add")
	p.no(exitUsage, "ends before it starts", "log", "add", "--tool", "x", "--end", "2h")
}

func TestTooManyCalls(t *testing.T) {
	p := somebody(t)
	// Keys that end at once, so that each command renews them.
	p.s.Change(func() { p.s.Expires = 0 })
	p.ok("login", p.s.URL)
	p.ok("use", fake.Code)
	after, renewing := "47", false
	p.s.Change(func() {
		p.s.Before = func(w http.ResponseWriter, r *http.Request) bool {
			if renewing != strings.HasSuffix(r.URL.Path, "/token") {
				return false
			}
			if after != "" {
				w.Header().Set("Retry-After", after)
			}
			fake.No(w, 429, "Too many requests.")
			return true
		}
	})
	p.no(exitLater, "Too many requests. Try again in 47s", "findings")
	// Renewing the keys can be refused the same way, and says the same.
	p.s.Change(func() { renewing = true })
	p.no(exitLater, "Too many requests. Try again in 47s", "log", "--limit", "1")
	// An older Flawtrail doesn't say how long.
	p.s.Change(func() { after = "" })
	p.no(exitLater, "Wait a minute and try again", "findings")
	// What is logged meanwhile waits.
	p.no(0, "Kept on this computer", "log", "add", "--tool", "nmap")
	p.s.Change(func() { p.s.Before = nil })
	has(t, p.ok("sync"), "One entry sent")
}

func TestKeptAndSent(t *testing.T) {
	p := signedIn(t)
	p.ok("use", fake.Code)
	var down atomic.Bool
	down.Store(true)
	p.s.Before = func(w http.ResponseWriter, _ *http.Request) bool {
		if down.Load() {
			fake.No(w, 503, "Down for a moment")
			return true
		}
		return false
	}
	_, _, said := p.run("log", "add", "--tool", "nmap", "--command", "nmap app.example", "--target", "app.example", "--finding", "F-01")
	has(t, said, "Kept on this computer, not sent yet")
	files, _ := filepath.Glob(filepath.Join(p.home, "kept", "*.json"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	b, _ := os.ReadFile(files[0])
	if strings.Contains(string(b), "nmap") || strings.Contains(string(b), "app.example") {
		t.Error("it isn't encrypted:", string(b))
	}
	has(t, p.ok("sync", "--dry-run"), "PT-26-014", "nmap app.example")
	p.no(exitWrong, "Down for a moment", "sync")
	down.Store(false)
	has(t, p.ok("status"), "one entry for the activity log waits to be sent")
	_, _, said = p.run("log")
	has(t, said, "One entry is still on this computer")
	has(t, p.ok("sync"), "One entry sent")
	has(t, p.ok("sync"), "Nothing waits")
	if log := p.s.Log(); len(log) != 1 || log[0]["findingId"] != "cmfinding1" {
		t.Error(log)
	}

	// The next one that goes through takes the others along.
	down.Store(true)
	p.run("log", "add", "--tool", "one")
	p.run("log", "add", "--tool", "two")
	down.Store(false)
	p.ok("log", "add", "--tool", "three")
	if len(p.s.Log()) != 4 {
		t.Error(p.s.Log())
	}

	// They go only to the server they are for.
	down.Store(true)
	p.run("log", "add", "--tool", "four")
	other := fake.New()
	defer other.Close()
	p.vars["FLAWTRAIL_URL"] = other.URL
	has(t, p.ok("sync"), "Nothing waits")
	p.vars["FLAWTRAIL_URL"] = p.s.URL

	// Without the key there is no way to open them.
	keyring.MockInit()
	down.Store(false)
	p.no(exitWrong, "--discard", "sync")
	has(t, p.ok("sync", "--discard"), "One entry thrown away")
}

func TestSyncFinishesWhatHasBegun(t *testing.T) {
	p := signedIn(t)
	a := &app{env: func(n string) string {
		return map[string]string{"FLAWTRAIL_HOME": p.home, "FLAWTRAIL_URL": p.s.URL, "FLAWTRAIL_TOKEN": fake.Token}[n]
	}, dir: p.dir, now: time.Now, out: io.Discard, err: io.Discard}
	s, err := a.connect()
	if err != nil {
		t.Fatal(err)
	}
	k := &kept{Address: s.address, Engagement: fake.Code, Code: fake.Code, Entry: flawtrail.NewLogEntry{Key: "k1", Tool: "nmap", StartedAt: time.Now()}}
	if _, err := a.send(t.Context(), s, k); err != nil {
		t.Fatal(err)
	}
	end := time.Now()
	k.Entry.EndedAt, k.Entry.Outcome = &end, "Exit code 0"
	if _, err := a.keep(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	if done, err := a.sync(t.Context(), s); err != nil || done.Sent != 1 {
		t.Error(done, err)
	}
	if log := p.s.Log(); len(log) != 1 || log[0]["outcome"] != "Exit code 0" || log[0]["endedAt"] == nil {
		t.Error(log)
	}
}

func TestErrorsForScripts(t *testing.T) {
	p := signedIn(t)
	code, out, err := p.run("finding", "cmother", "--json")
	var e struct {
		Error struct {
			Message          string
			ExitCode, Status int
		}
	}
	if code != 5 || out != "" || json.Unmarshal([]byte(err), &e) != nil || e.Error.ExitCode != 5 || e.Error.Status != 404 {
		t.Error(code, out, err)
	}
	p.no(exitUsage, "--help", "findings", "--nothing")
	p.no(exitUsage, "--help", "nothing")
	p.s.Close()
	p.no(exitUnreachable, "Can't reach", "engagements")
}

func TestCompletions(t *testing.T) {
	p := somebody(t)
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		if out := p.ok("completion", shell); len(out) < 500 {
			t.Error(shell, out)
		}
	}
	has(t, p.ok("__complete", "findings", "--severity", ""), "critical", "info")
	for _, topic := range []string{"exit-codes", "environment", "files", "secrets"} {
		if out := p.ok("help", topic); len(out) < 200 {
			t.Error(topic, out)
		}
	}
}

func TestScope(t *testing.T) {
	p := signedIn(t)
	p.vars["FLAWTRAIL_ENGAGEMENT"] = fake.Code
	p.now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	has(t, p.ok("scope"), "PT-26-014, Payment API", "In scope\n  https://api.example.com", "Out of scope, never test these\n  mail.example.com (Run by others)")
	has(t, p.ok("scope", "https://api.example.com/v2"), "https://api.example.com/v2: in scope", "Because of  https://api.example.com")
	p.no(exitMaybe, "cdn.example.net: on neither list\n  Ask before", "scope", "https://api.example.com", "cdn.example.net")
	p.no(exitNothing, "mail.example.com: out of scope\n  Because of  mail.example.com (Run by others)", "scope", "cdn.example.net", "mail.example.com")
	p.in = "https://api.example.com\n\nmail.example.com\n"
	code, out, _ := p.run("scope", "-", "--json")
	var got struct {
		Answers []struct {
			Address, Answer string
		}
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != exitNothing || len(got.Answers) != 2 || got.Answers[0].Answer != "in" || got.Answers[1].Answer != "out" {
		t.Error(code, out, err)
	}
	p.in = ""
	p.no(exitUsage, "no addresses", "scope", "-")
	// A long scope has the rest as bare names. They count too.
	p.s.Change(func() {
		p.s.Before = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != "/api/v1/engagements/"+fake.Engagement {
				return false
			}
			_, _ = io.WriteString(w, `{"id":"cmengagement1","code":"PT-26-014","acceptsSubmissions":true,"testPeriod":{"start":"2026-11-01T00:00:00Z","end":"2026-12-03T00:00:00Z"},"scope":{"in":[{"kind":"url","value":"https://a.example"}],"out":[],"alsoIn":["b.example"],"alsoOut":["c.example","Anything at night"],"note":"x"}}`)
			return true
		}
	})
	has(t, p.ok("scope"), "The test period is over.", "  b.example", "  c.example")
	has(t, p.ok("scope", "b.example"), "b.example: in scope", "read it yourself\n  Anything at night")
	p.no(exitNothing, "The test period is over. Ask before you test.", "scope", "c.example")
}

func TestLeads(t *testing.T) {
	p := signedIn(t)
	p.vars["FLAWTRAIL_ENGAGEMENT"] = fake.Code
	has(t, p.ok("leads"), "No open leads")
	has(t, p.ok("leads", "add", "/api/export takes any customer id"), "flawtrail leads done cmlead1")
	p.in = "Second one, password=hunter2\n"
	if _, _, err := p.run("leads", "add", "-"); !strings.Contains(err, "Hidden: a password.") {
		t.Error(err)
	}
	out := p.ok("leads")
	has(t, out, "Second one, password=…", "Lead  cmlead1", "From  Recon agent")
	if strings.Index(out, "Second") > strings.Index(out, "/api/export") {
		t.Error("the newest isn't first")
	}
	p.no(exitUsage, "Say what came of it", "leads", "done", "cmlead1")
	p.no(exitNotFound, "no finding F-09", "leads", "done", "cmlead1", "--finding", "F-09")
	p.no(exitNotFound, "doesn't exist", "leads", "done", "cmother", "x")
	has(t, p.ok("leads", "done", "cmlead1", "It", "checks the owner"), "The lead is done")
	has(t, p.ok("leads", "done", "cmlead2", "--finding", "F-01"), "The lead is done")
	has(t, p.ok("leads", "--done"), "Outcome  It checks the owner", "Finding  F-01  Any customer")
	p.ok("leads", "open", "cmlead1", "Needs a second", "customer")
	has(t, p.ok("leads"), "Outcome  Needs a second customer")
	var list []flawtrail.Lead
	if err := json.Unmarshal([]byte(p.ok("leads", "--json")), &list); err != nil || len(list) != 1 || list[0].ID != "cmlead1" {
		t.Error(list, err)
	}
	p.in = ""
	p.no(exitUsage, "The lead is empty", "leads", "add")
}

func TestChanges(t *testing.T) {
	p := signedIn(t)
	p.vars["FLAWTRAIL_ENGAGEMENT"] = fake.Code
	has(t, p.ok("changes"), "In the last week: nothing.")
	p.s.Happened("dismissed_finding", "cmfinding2", map[string]any{"text": "That is how it is meant.\nSee the manual."})
	p.s.Happened("changed_severity", "cmfinding1", map[string]any{"from": "low", "to": "high"})
	p.s.Happened("updated_scope", "", map[string]any{"nowOutOfScope": []string{"10.0.4.12", "10.0.4.13"}})
	p.now = p.now.Add(time.Hour)
	out := p.ok("changes")
	has(t, out, "Since you last looked, ", "Aisha Rahman: dismissed finding, cmfinding2 Something", "    That is how it is meant.\n    See the manual.", "Aisha Rahman: changed severity, F-01 Any customer", "    from low to high\n", "now out of scope 10.0.4.12, 10.0.4.13", "Read it again: flawtrail scope")
	if strings.Contains(out, "\x1b") {
		t.Error("a title can write to the terminal")
	}
	has(t, p.ok("changes"), "nothing.")
	// Looking back leaves the place where it was.
	p.s.Happened("commented", "cmfinding1", map[string]any{"text": "Fixed?"})
	has(t, p.ok("changes", "--since", "2h"), "dismissed finding", "Fixed?")
	has(t, p.ok("changes", "--finding", "F-01"), "Fixed?", "changed severity")
	out = p.ok("changes", "--json")
	var c flawtrail.Changes
	if err := json.Unmarshal([]byte(out), &c); err != nil || len(c.Changes) != 1 || c.Changes[0].Text != "Fixed?" || c.More {
		t.Error(out, err)
	}
	// A page at a time.
	for range 5 {
		p.s.Happened("commented", "cmfinding1", nil)
	}
	has(t, p.ok("changes", "--limit", "3"), "There are more. Run it again")
	if got := strings.Count(p.ok("changes", "--limit", "0"), "commented"); got != 2 {
		t.Error(got)
	}
	// Somebody else on this computer has a place of their own, and nothing secret is written down.
	p.vars["FLAWTRAIL_ENGAGEMENT"], p.vars["FLAWTRAIL_TOKEN"] = fake.Engagement, fake.ReadOnly
	has(t, p.ok("changes"), "In the last week")
	b, _ := os.ReadFile(filepath.Join(p.home, "seen.json"))
	if text := string(b); strings.Count(text, "next") != 2 || strings.Contains(text, "sk_") || strings.Contains(text, "PT-") || strings.Contains(text, "http") {
		t.Error(text)
	}
	if err := os.WriteFile(filepath.Join(p.home, "seen.json"), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	has(t, p.ok("changes"), "In the last week")
}

func TestEdit(t *testing.T) {
	p := signedIn(t)
	p.vars["FLAWTRAIL_ENGAGEMENT"] = fake.Code
	sent := func() map[string]any {
		t.Helper()
		calls := p.s.Calls("PATCH", "/api/v1/findings/")
		if len(calls) == 0 {
			t.Fatal("nothing was sent")
		}
		return calls[len(calls)-1].JSON()
	}
	has(t, p.ok("new", "--title", "Orders of others", "--severity", "high", "--team-note", "Not tried: changing one"), "correct it with flawtrail edit cmfinding3", "Its id until it has a number: cmfinding3")
	if got := p.s.Calls("POST", "/api/v1/engagements/cmengagement1/findings")[0].JSON(); got["teamNote"] != "Not tried: changing one" {
		t.Error(got)
	}
	has(t, p.ok("finding", "cmfinding3"), "Id", "cmfinding3", "Does it work for invoices too?", "Still to write  Impact: Say how many customers", "Empty           impact", "You can change  title, severity", "Revision        one")
	has(t, p.ok("edit", "cmfinding3", "--severity", "medium", "--impact", "", "--affected", "GET /a", "--affected", "GET /b", "--field", "floor="), "Changed.", "affected, fields, impact, severity", "one+")
	if got := fmt.Sprint(sent()); got != "map[affected:[GET /a GET /b] fields:map[floor:<nil>] impact: revision:one severity:medium]" {
		t.Error(got)
	}
	// Only what the file has. Its proof was sent before.
	path := p.write("finding.md", "---\ncwe: 639\n---\n## Description\nNew text.\n\n## Evidence\n\n```\nx\n```\n")
	if _, _, err := p.run("edit", "cmfinding3", path); !strings.Contains(err, "flawtrail evidence add cmfinding3") {
		t.Error(err)
	}
	if got := fmt.Sprint(sent()); got != "map[cwe:639 description:New text. revision:one+]" {
		t.Error(got)
	}
	p.no(exitUsage, "Say what to change", "edit", "cmfinding3")
	p.no(exitLater, "Somebody changed it since you read it", "edit", "cmfinding3", "--title", "x", "--revision", "old")
	// Somebody else wrote in it. A comment isn't that.
	p.s.Happened("commented", "cmfinding3", nil)
	p.ok("edit", "cmfinding3", "--title", "y")
	p.s.Happened("edited_finding", "cmfinding3", nil)
	before := len(p.s.Calls("PATCH", "/"))
	p.no(exitLater, "Aisha Rahman wrote in it too", "edit", "cmfinding3", "--title", "x")
	if len(p.s.Calls("PATCH", "/")) != before {
		t.Error("it was sent anyway")
	}
	p.ok("edit", "cmfinding3", "--title", "x", "--revision", "one+++")
	has(t, p.ok("edit", "F-01", "--cwe", "", "--dry-run"), `"cwe": ""`)

	has(t, p.ok("comment", "F-01", "Tried", "again: 403"), "The team can read it")
	if got := p.s.Calls("POST", "/api/v1/findings/cmfinding1/comments"); len(got) != 1 || got[0].JSON()["text"] != "Tried again: 403" {
		t.Error(got)
	}
	has(t, p.ok("evidence", "remove", "cmev1"), "One piece of evidence removed")
	p.no(exitNotFound, "cmev9: ", "evidence", "remove", "cmev9")
}

func TestInbox(t *testing.T) {
	p := signedIn(t)
	has(t, p.ok("inbox"), "nothing in the inbox")
	p.no(exitUsage, "no title", "inbox", "add", "--severity", "high")
	path := p.write("finding.md", "---\ntitle: Old admin page\nseverity: high\n---\nIt has no password.\n\n## Evidence\n\n```\nx\n```\n")
	has(t, p.ok("inbox", "add", path, "--hint", "In the DNS of the portal"), "In the shared inbox")
	got := p.s.Calls("POST", "/api/v1/inbox")[0].JSON()
	if got["title"] != "Old admin page" || got["hint"] != "In the DNS of the portal" || len(got["evidence"].([]any)) != 1 {
		t.Error(got)
	}
	has(t, p.ok("inbox"), "cmreport1", "waiting", "Old admin page")
	p.no(exitUsage, "--state is one of waiting, accepted, dismissed", "inbox", "--state", "x")
}

func TestLogOutcome(t *testing.T) {
	p := signedIn(t)
	p.vars["FLAWTRAIL_ENGAGEMENT"] = fake.Code
	p.ok("log", "add", "--tool", "nmap", "--outcome", "Exit code 0")
	end := p.s.Log()[0]["endedAt"]
	p.now = p.now.Add(time.Hour)
	has(t, p.ok("log", "outcome", "last", "Only 22", "and 443", "--finding", "F-01"), "in the log now")
	if e := p.s.Log()[0]; e["outcome"] != "Only 22 and 443" || e["endedAt"] != end || e["findingId"] != "cmfinding1" {
		t.Error(e)
	}
	p.no(exitUsage, "holds 200 letters", "log", "outcome", "last", strings.Repeat("x", 201))
}

func TestStatusSaysWhichEngagement(t *testing.T) {
	p := signedIn(t)
	has(t, p.ok("status"), "Engagement   none yet", "Permissions  Submit findings, Write to the activity log, Import scans")
	p.vars["FLAWTRAIL_ENGAGEMENT"] = "pt-26-014"
	has(t, p.ok("status"), "PT-26-014, from FLAWTRAIL_ENGAGEMENT")
	has(t, p.ok("status", "-e", "PT-99-001"), "PT-99-001, from --engagement. It isn't among the open ones")
	delete(p.vars, "FLAWTRAIL_ENGAGEMENT")
	p.ok("use", fake.Code)
	has(t, p.ok("status"), "PT-26-014, from "+filepath.Join(p.dir, ".flawtrail"))
}
