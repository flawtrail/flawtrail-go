// Package fake is a small Flawtrail for tests: it signs in, keeps findings and an activity
// log in memory, and is as strict about keys as the real one.
package fake

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Token is a token that works, and ReadOnly one that may only read.
const (
	Token    = "sk_test_0123456789abcdefghij"
	ReadOnly = "sk_test_readonly9abcdefghij"
	// Engagement is the one there is.
	Engagement = "cmengagement1"
	Code       = "PT-26-014"
)

// Call is a request that came in.
type Call struct {
	Method, Path, Query string
	Header              http.Header
	Body                []byte
}

// JSON reads the body.
func (c Call) JSON() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(c.Body, &m)
	return m
}

type connection struct {
	client, challenge, redirect string
	code, access, refresh       string
	spent                       map[string]bool
	scope                       string
	ended                       bool
}

// Server is the fake.
type Server struct {
	*httptest.Server

	mu          sync.Mutex
	calls       []Call
	connections []*connection
	findings    []map[string]any
	log         []map[string]any
	leads       []map[string]any
	reports     []map[string]any
	// changes are what others did, for GET …/changes. The point to read on from is how many were read.
	changes []map[string]any
	themes  []*Theme
	keys    map[string]string
	renewed int
	reused  int

	// The fields below are changed in [Server.Change] once the server is in use.

	// Before can answer a call instead: it returns true when it did.
	Before func(w http.ResponseWriter, r *http.Request) bool
	// Gives is the scope that the person gives, whatever was asked. Empty: what was asked.
	Gives string
	// Refuse is whether the person presses Don't allow.
	Refuse bool
	// Expires is how long an access token works.
	Expires time.Duration
	// Metadata changes what /.well-known answers.
	Metadata func(path string, m map[string]any)
}

// New starts one.
func New() *Server {
	s := &Server{keys: map[string]string{}, Expires: time.Hour}
	s.findings = []map[string]any{
		{"id": "cmfinding1", "number": 1, "ref": "F-01", "fullRef": Code + "-F01", "title": "Any customer can read the orders of others", "severity": "high", "state": "in_review", "source": "manual"},
		{"id": "cmfinding2", "ref": nil, "title": "Something \x1b[31mred\x1b[0m from a scanner", "severity": "low", "state": "triage", "source": "import"},
	}
	s.Server = httptest.NewServer(s)
	// Clients write localhost, as people do.
	s.URL = strings.Replace(s.URL, "127.0.0.1", "localhost", 1)
	return s
}

// Change changes how it answers.
func (s *Server) Change(how func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	how()
}

// Renewed is how often keys were renewed, and how often a spent refresh token came again.
func (s *Server) Renewed() (times, reused int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.renewed, s.reused
}

// NewTLS starts one with a certificate, and returns the authority to trust for it, as PEM.
func NewTLS() (*Server, []byte) {
	s := New()
	s.Close()
	s.Server = httptest.NewUnstartedServer(s)
	// A client that doesn't trust it is part of a test.
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	return s, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

// Calls returns what came in, for one method and the beginning of a path.
func (s *Server) Calls(method, path string) []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Call
	for _, c := range s.calls {
		if c.Method == method && strings.HasPrefix(c.Path, path) {
			out = append(out, c)
		}
	}
	return out
}

// Log returns the activity log, in the order it was written.
func (s *Server) Log() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.log)
}

// Happened adds something that somebody else did. finding is empty when it is about none.
func (s *Server) Happened(action, finding string, details map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := map[string]any{"at": time.Now().UTC().Format(time.RFC3339), "action": action, "by": map[string]any{"name": "Aisha Rahman", "kind": "human"}, "finding": nil}
	for _, f := range s.findings {
		if f["id"] == finding {
			c["finding"] = map[string]any{"id": f["id"], "ref": f["ref"], "title": f["title"]}
		}
	}
	for k, v := range details {
		c[k] = v
	}
	s.changes = append(s.changes, c)
}

// End ends all connections, as somebody does under Your account.
func (s *Server) End() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.connections {
		c.ended = true
	}
}

// Open is how many connections haven't ended.
func (s *Server) Open() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.connections {
		if !c.ended && c.access != "" {
			n++
		}
	}
	return n
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// No answers as Flawtrail does when something is wrong.
func No(w http.ResponseWriter, status int, message string) {
	answer(w, status, map[string]any{"error": true, "statusCode": status, "statusMessage": message, "message": message})
}

func oauthNo(w http.ResponseWriter, status int, code, text string) {
	answer(w, status, map[string]any{"error": code, "error_description": text})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if r.ContentLength < 0 && len(body) > 1<<20 {
		No(w, http.StatusRequestEntityTooLarge, "The request is too large.")
		return
	}
	s.mu.Lock()
	s.calls = append(s.calls, Call{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), body})
	before := s.Before
	s.mu.Unlock()
	if before != nil && before(w, r) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case strings.HasPrefix(r.URL.Path, "/.well-known/"):
		s.wellKnown(w, r.URL.Path)
	case r.URL.Path == "/api/oauth/register":
		answer(w, 201, map[string]any{"client_id": "client." + base64.RawURLEncoding.EncodeToString(body)})
	case r.URL.Path == "/oauth/authorize":
		s.authorize(w, r)
	case r.URL.Path == "/api/oauth/token":
		s.token(w, r, body)
	case r.URL.Path == "/api/oauth/revoke":
		form, _ := url.ParseQuery(string(body))
		for _, c := range s.connections {
			if c.client == form.Get("client_id") && (c.refresh == form.Get("token") || c.access == form.Get("token")) {
				c.ended = true
			}
		}
		answer(w, 200, map[string]any{})
	case r.URL.Path == "/api/uploads":
		if r.Header.Get("Authorization") != "Bearer pass" {
			No(w, 401, "This address needs a pass from get_upload_address.")
			return
		}
		kind := "image"
		if strings.HasPrefix(string(body), "%PDF") {
			kind = "file"
		}
		answer(w, 200, map[string]any{"fileId": fmt.Sprintf("cmfile%d", len(body)), "kind": kind, "width": 1, "height": 1, "message": "Nobody sees it yet."})
	case strings.HasPrefix(r.URL.Path, "/api/v1/"):
		s.api(w, r, body)
	default:
		No(w, 404, "Nothing here.")
	}
}

func (s *Server) wellKnown(w http.ResponseWriter, path string) {
	var m map[string]any
	switch path {
	case "/.well-known/oauth-protected-resource/api/v1":
		m = map[string]any{"resource": s.URL + "/api/v1", "authorization_servers": []string{s.URL}}
	case "/.well-known/oauth-authorization-server":
		m = map[string]any{
			"issuer": s.URL, "authorization_endpoint": s.URL + "/oauth/authorize", "token_endpoint": s.URL + "/api/oauth/token",
			"registration_endpoint": s.URL + "/api/oauth/register", "revocation_endpoint": s.URL + "/api/oauth/revoke",
			"code_challenge_methods_supported": []string{"S256"}, "authorization_response_iss_parameter_supported": true,
		}
	default:
		No(w, 404, "Nothing here.")
		return
	}
	if s.Metadata != nil {
		s.Metadata(path, m)
	}
	answer(w, 200, m)
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || q.Get("resource") != s.URL+"/api/v1" || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" {
		No(w, 400, "The app asked for something else.")
		return
	}
	to := url.Values{"state": {q.Get("state")}, "iss": {s.URL}}
	if s.Refuse {
		to.Set("error", "access_denied")
	} else {
		scope := q.Get("scope")
		if s.Gives != "" {
			scope = s.Gives
		}
		c := &connection{client: q.Get("client_id"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), code: "mcc_" + rand.Text(), scope: scope, spent: map[string]bool{}}
		s.connections = append(s.connections, c)
		to.Set("code", c.code)
	}
	back.RawQuery = to.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (s *Server) token(w http.ResponseWriter, r *http.Request, body []byte) {
	form, _ := url.ParseQuery(string(body))
	if form.Get("resource") != s.URL+"/api/v1" {
		oauthNo(w, 400, "invalid_target", "Tokens from here are only for this address.")
		return
	}
	for _, c := range s.connections {
		if c.client != form.Get("client_id") || c.ended {
			continue
		}
		switch form.Get("grant_type") {
		case "authorization_code":
			made := sha256.Sum256([]byte(form.Get("code_verifier")))
			if c.code == "" || c.code != form.Get("code") || c.challenge != base64.RawURLEncoding.EncodeToString(made[:]) || c.redirect != form.Get("redirect_uri") {
				continue
			}
			c.code = ""
		case "refresh_token":
			if c.spent[form.Get("refresh_token")] {
				s.reused++
				c.ended = true
				oauthNo(w, 400, "invalid_grant", "That was used before, so this connection has ended. Sign in again.")
				return
			}
			if c.refresh == "" || c.refresh != form.Get("refresh_token") {
				continue
			}
			c.spent[c.refresh] = true
			s.renewed++
		}
		c.access, c.refresh = "mca_"+rand.Text(), "mcr_"+rand.Text()
		answer(w, 200, map[string]any{"access_token": c.access, "refresh_token": c.refresh, "token_type": "Bearer", "expires_in": int(s.Expires.Seconds()), "scope": c.scope})
		return
	}
	oauthNo(w, 400, "invalid_grant", "That is unknown, spent or expired. Sign in again.")
}

func (s *Server) api(w http.ResponseWriter, r *http.Request, body []byte) {
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	scope, direct := "", false
	var on *connection
	switch key {
	case Token:
		scope = "write"
	case ReadOnly:
		scope = "read"
	default:
		for _, c := range s.connections {
			if !c.ended && c.access == key && key != "" {
				on, scope, direct = c, "read", strings.Contains(c.scope, "direct")
				if strings.Contains(c.scope, "submit") {
					scope = "write"
				}
			}
		}
	}
	if scope == "" {
		No(w, 401, "This connection ended or has to be renewed. Sign in again from the app.")
		return
	}
	if r.Method != http.MethodGet && scope != "write" {
		No(w, 403, "That token is read-only.")
		return
	}
	var in map[string]any
	if len(body) > 0 && json.Unmarshal(body, &in) != nil {
		No(w, 400, "Invalid request")
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
	if len(parts) > 1 && parts[0] == "engagements" && parts[1] != Engagement {
		No(w, 404, "That engagement doesn't exist or was deleted.")
		return
	}
	if parts[0] == "themes" {
		s.themesAPI(w, r, parts[1:], in)
		return
	}
	about := map[string]any{"id": Engagement, "code": Code, "title": "Payment API", "type": "api", "status": "active", "startDate": "2026-12-01T00:00:00.000Z", "endDate": "2026-12-18T00:00:00.000Z", "myRole": "agent", "systems": []any{map[string]any{"key": "PAY", "name": "Payment API"}}, "acceptsSubmissions": true}
	route := r.Method + " " + parts[0]
	if len(parts) > 2 {
		route += " " + parts[2]
	} else if len(parts) > 1 {
		route += " one"
	}
	now := time.Now().UTC().Format(time.RFC3339)
	switch route {
	case "GET me":
		me := map[string]any{"id": "cmagent1", "name": "Recon agent", "kind": "agent", "role": map[string]any{"key": "agent", "name": "AI agent"}, "permissions": []string{"agent.submit"}, "token": map[string]any{"id": "cmtoken1", "scope": scope, "may": []string{"findings", "log", "imports", "themes"}, "engagementIds": nil}, "connection": nil}
		if on != nil {
			me["connection"] = map[string]any{"app": "Flawtrail command line", "person": map[string]any{"id": "cmperson1", "name": "Aisha Rahman"}, "everywhere": false, "direct": direct, "endsAt": "2027-06-24T10:00:00.000Z"}
		}
		answer(w, 200, me)
	case "GET engagements":
		answer(w, 200, []any{about})
	case "GET engagements one":
		about["testPeriod"] = map[string]any{"start": "2026-12-01T00:00:00.000Z", "end": "2026-12-18T00:00:00.000Z"}
		about["scope"] = map[string]any{"in": []any{map[string]any{"kind": "url", "value": "https://api.example.com", "notes": "", "system": "PAY"}}, "out": []any{map[string]any{"kind": "domain", "value": "mail.example.com", "notes": "Run by others", "system": nil}}}
		delete(about, "startDate")
		delete(about, "endDate")
		answer(w, 200, about)
	case "GET engagements findings":
		out := []any{}
		for _, f := range s.findings {
			if st := r.URL.Query().Get("state"); st == "" || st == f["state"] {
				out = append(out, f)
			}
		}
		answer(w, 200, out)
	case "POST engagements findings":
		if in["title"] == nil || in["title"] == "" {
			No(w, 400, "title: Too small: expected string to have >=1 characters")
			return
		}
		state, ref := "triage", any(nil)
		if direct {
			state, ref = "draft", fmt.Sprintf("F-%02d", len(s.findings)+1)
		}
		f := map[string]any{"id": fmt.Sprintf("cmfinding%d", len(s.findings)+1), "ref": ref, "title": in["title"], "severity": in["severity"], "state": state, "source": "agent", "revision": "one"}
		s.findings = append(s.findings, f)
		answer(w, 201, map[string]any{"findingId": f["id"], "engagementId": Engagement, "merged": false, "state": state, "ref": ref, "addedAffected": 0, "addedEvidence": 0, "revision": "one", "message": "Submitted to the triage queue of " + Code + ". A tester will review it. Until then you can correct it with update_finding."})
	case "POST engagements notes":
		answer(w, 201, map[string]any{"noteId": "cmnote1", "createdAt": now})
	case "POST engagements imports":
		answer(w, 201, map[string]any{"batchId": "cmbatch1", "tool": "nuclei", "created": 2, "updated": 0, "unchanged": 1, "skipped": 0, "warnings": []string{}})
	case "GET engagements log":
		s.readLog(w, r.URL.Query())
	case "POST engagements log":
		s.addLog(w, in)
	case "PATCH engagements log":
		if id, linked := in["findingId"].(string); linked && !slices.ContainsFunc(s.findings, func(f map[string]any) bool { return f["id"] == id }) {
			No(w, 400, "findingId: no such finding in this engagement.")
			return
		}
		for _, e := range s.log {
			if e["id"] == parts[3] {
				for k, v := range in {
					e[k] = v
				}
				answer(w, 200, map[string]any{"id": e["id"]})
				return
			}
		}
		No(w, 404, "That entry doesn't exist or was deleted.")
	case "GET findings one":
		for _, f := range s.findings {
			if f["id"] == parts[1] {
				full := map[string]any{"engagementId": Engagement, "revision": "one", "canUpdate": []string{"title", "severity"}, "empty": []string{"impact"}, "todos": []any{map[string]any{"section": "Impact", "text": "Say how many customers"}}, "comments": []any{map[string]any{"id": "cmcomment1", "visibility": "internal", "by": map[string]any{"name": "Aisha Rahman", "kind": "human"}, "about": nil, "resolved": false, "text": "Does it work for invoices too?", "createdAt": now}}, "affected": []string{"GET /api/orders/{id}"}, "description": "It checks **who** you are.", "impact": "", "steps": "1. Sign in", "recommendation": "", "createdAt": now, "createdBy": map[string]any{"name": "Aisha Rahman", "kind": "human"}, "evidence": []any{map[string]any{"id": "cmev1", "kind": "http", "caption": "The order", "createdAt": now}}, "cvss": map[string]any{"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "score": 6.5, "version": "3.1"}}
				for k, v := range f {
					full[k] = v
				}
				delete(full, "number")
				delete(full, "fullRef")
				answer(w, 200, full)
				return
			}
		}
		No(w, 404, "That finding doesn't exist or was deleted.")
	case "PATCH findings one":
		for _, f := range s.findings {
			if f["id"] != parts[1] {
				continue
			}
			had := f["revision"]
			if had == nil {
				had = "one"
			}
			if in["revision"] != had {
				answer(w, 409, map[string]any{"statusMessage": "Somebody changed this finding since you read it.", "data": map[string]any{"code": "changed", "now": f}})
				return
			}
			changed := []string{}
			for k, v := range in {
				if k != "revision" {
					f[k] = v
					changed = append(changed, k)
				}
			}
			slices.Sort(changed)
			f["revision"] = fmt.Sprint(had, "+")
			answer(w, 200, map[string]any{"findingId": f["id"], "engagementId": Engagement, "state": f["state"], "severity": f["severity"], "revision": f["revision"], "changed": changed, "left": []string{}, "message": "Changed."})
			return
		}
		No(w, 404, "That finding doesn't exist or was deleted.")
	case "POST findings comments":
		s.findings[0]["said"] = in["text"]
		answer(w, 201, map[string]any{"commentId": "cmcomment2", "findingId": parts[1], "visibility": "internal", "createdAt": now})
	case "GET engagements changes", "GET findings changes":
		s.readChanges(w, r.URL.Query(), parts)
	case "GET engagements leads":
		out := []any{}
		for _, l := range slices.Backward(s.leads) {
			if l["done"] == (r.URL.Query().Get("done") == "true") {
				out = append(out, l)
			}
		}
		answer(w, 200, out)
	case "POST engagements leads":
		l := map[string]any{"id": fmt.Sprintf("cmlead%d", len(s.leads)+1), "text": in["text"], "done": false, "outcome": nil, "finding": nil, "by": map[string]any{"name": "Recon agent", "kind": "agent"}, "createdAt": now, "doneAt": nil}
		s.leads = append(s.leads, l)
		answer(w, 201, map[string]any{"leadId": l["id"], "createdAt": now})
	case "PATCH leads one":
		for _, l := range s.leads {
			if l["id"] != parts[1] {
				continue
			}
			if v, ok := in["outcome"]; ok {
				l["outcome"] = v
			}
			if id, ok := in["findingId"]; ok {
				l["finding"] = map[string]any{"id": id, "ref": "F-01", "title": "Any customer can read the orders of others"}
			}
			if v, ok := in["done"]; ok {
				l["done"] = v
			}
			answer(w, 200, map[string]any{"leadId": l["id"], "done": l["done"], "outcome": l["outcome"], "findingId": in["findingId"]})
			return
		}
		No(w, 404, "That lead doesn't exist or was deleted.")
	case "DELETE evidence one":
		if parts[1] != "cmev1" {
			No(w, 404, "That evidence doesn't exist or was deleted.")
			return
		}
		answer(w, 200, map[string]any{"evidenceId": parts[1], "findingId": "cmfinding1", "removed": true})
	case "POST findings evidence":
		list, _ := in["evidence"].([]any)
		if len(list) == 0 || len(list) > 10 {
			No(w, 400, "evidence: between 1 and 10")
			return
		}
		more, _ := in["affected"].([]any)
		ids := make([]string, len(list))
		for i := range ids {
			ids[i] = fmt.Sprintf("cmev%d", i+2)
		}
		answer(w, 201, map[string]any{"findingId": parts[1], "addedEvidence": len(list), "addedAffected": len(more), "evidenceIds": ids})
	case "POST uploads":
		// Another host on purpose: a client sends files only where it was told to by the person.
		answer(w, 200, map[string]any{"address": "https://elsewhere.example/api/uploads", "method": "PUT", "header": "Authorization: Bearer pass", "command": "curl", "worksForMinutes": 10})
	case "POST inbox":
		s.reports = append(s.reports, map[string]any{"id": "cmreport1", "title": in["title"], "severity": in["severity"], "state": "waiting", "fingerprint": nil, "reason": nil, "createdAt": now, "decidedAt": nil, "finding": nil, "canUpdate": true, "revision": "one"})
		answer(w, 201, map[string]any{"reportId": "cmreport1", "merged": false, "state": "waiting", "addedAffected": 0, "addedEvidence": 0, "message": "In the shared inbox."})
	case "GET inbox":
		out := []any{}
		for _, rep := range s.reports {
			if st := r.URL.Query().Get("state"); st == "" || st == rep["state"] {
				out = append(out, rep)
			}
		}
		answer(w, 200, out)
	case "GET requests":
		answer(w, 200, []any{})
	case "GET tools":
		answer(w, 200, []any{map[string]any{"name": "jira_comment", "title": "Comment", "description": "", "level": "ask", "inputSchema": map[string]any{"type": "object"}}})
	case "POST tools one":
		if parts[1] == "jira_comment" {
			answer(w, 202, map[string]any{"requestId": "cmrequest1", "state": "waiting"})
			return
		}
		answer(w, 200, map[string]any{"answer": map[string]any{"issue": "PAY-81"}})
	default:
		No(w, 404, "Nothing here.")
	}
}

func (s *Server) readChanges(w http.ResponseWriter, q url.Values, parts []string) {
	limit, start := 50, 0
	if v := q.Get("limit"); v != "" {
		_, _ = fmt.Sscan(v, &limit)
	}
	if rest, ok := strings.CutPrefix(q.Get("since"), "after-"); ok {
		_, _ = fmt.Sscan(rest, &start)
	}
	page, at := []any{}, start
	for ; at < len(s.changes) && len(page) < limit; at++ {
		about, _ := s.changes[at]["finding"].(map[string]any)
		if parts[0] == "engagements" || about["id"] == parts[1] {
			page = append(page, s.changes[at])
		}
	}
	answer(w, 200, map[string]any{"changes": page, "more": at < len(s.changes), "next": fmt.Sprintf("after-%d", at)})
}

func (s *Server) addLog(w http.ResponseWriter, in map[string]any) {
	list, _ := in["entries"].([]any)
	if len(list) == 0 || len(list) > 200 {
		No(w, 400, "entries: Too small: expected array to have >=1 items")
		return
	}
	added, known, ids := 0, 0, []string{}
	for i, x := range list {
		e, _ := x.(map[string]any)
		if tool, _ := e["tool"].(string); tool == "" {
			No(w, 400, fmt.Sprintf("entries.%d.tool: Say what tool or kind of work it was.", i))
			return
		}
		key, _ := e["key"].(string)
		if id := s.keys[key]; key != "" && id != "" {
			known++
			ids = append(ids, id)
			continue
		}
		e["id"] = fmt.Sprintf("cmlog%d", len(s.log)+1)
		s.log = append(s.log, e)
		s.keys[key] = e["id"].(string)
		added++
		ids = append(ids, e["id"].(string))
	}
	answer(w, 201, map[string]any{"added": added, "known": known, "ids": ids})
}

func (s *Server) readLog(w http.ResponseWriter, q url.Values) {
	at := func(v any) (time.Time, bool) {
		text, _ := v.(string)
		t, err := time.Parse(time.RFC3339Nano, text)
		return t, err == nil
	}
	from, hasFrom := at(q.Get("from"))
	to, hasTo := at(q.Get("to"))
	var found []map[string]any
	for _, e := range s.log {
		started, _ := at(e["startedAt"])
		ended, hasEnd := at(e["endedAt"])
		if (hasTo && started.After(to)) || (hasFrom && started.Before(from) && (!hasEnd || ended.Before(from))) {
			continue
		}
		if text, _ := json.Marshal(e); !strings.Contains(strings.ToLower(string(text)), strings.ToLower(q.Get("q"))) {
			continue
		}
		full := map[string]any{"who": "Recon agent", "kind": "agent", "app": nil, "command": "", "source": "", "target": "", "account": "", "description": "", "output": "", "outcome": "", "tags": []string{}, "finding": nil, "own": true, "endedAt": nil}
		for k, v := range e {
			if k != "key" && k != "findingId" {
				full[k] = v
			}
		}
		for _, f := range s.findings {
			if f["id"] == e["findingId"] {
				full["finding"] = map[string]any{"id": f["id"], "ref": f["ref"], "title": f["title"]}
			}
		}
		found = append(found, full)
	}
	slices.SortStableFunc(found, func(a, b map[string]any) int {
		x, _ := at(a["startedAt"])
		y, _ := at(b["startedAt"])
		return y.Compare(x)
	})
	limit, start := 50, 0
	if v := q.Get("limit"); v != "" {
		_, _ = fmt.Sscan(v, &limit)
	}
	if v := q.Get("after"); v != "" {
		_, _ = fmt.Sscan(v, &start)
	}
	end := min(start+limit, len(found))
	var next any
	if end < len(found) {
		next = fmt.Sprint(end)
	}
	page := found[min(start, end):end]
	if page == nil {
		page = []map[string]any{}
	}
	answer(w, 200, map[string]any{"entries": page, "next": next})
}
