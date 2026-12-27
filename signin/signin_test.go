package signin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flawtrail/flawtrail-go/internal/fake"
	"github.com/flawtrail/flawtrail-go/internal/lockfile"
)

// visit is a browser: it goes to the page, and where that sends it.
func visit(address string) error {
	go func() {
		res, err := http.Get(address)
		if err == nil {
			_ = res.Body.Close()
		}
	}()
	return nil
}

func start(t *testing.T) *fake.Server {
	t.Helper()
	s := fake.New()
	t.Cleanup(s.Close)
	return s
}

func TestSignIn(t *testing.T) {
	s := start(t)
	k, err := SignIn(t.Context(), Config{Address: s.URL + "/login", App: "My scanner", Open: visit})
	if err != nil {
		t.Fatal(err)
	}
	if k.Address != s.URL || !k.Can(Submit) || k.Can(Direct) || time.Until(k.Expiry) < 59*time.Minute || k.RefreshToken == "" {
		t.Error("wrong keys")
	}
	if text := fmt.Sprintf("%v %+v %#v %s", *k, k, *k, k); strings.Contains(text, k.AccessToken) || strings.Contains(text, k.RefreshToken) {
		t.Error("printing the keys shows them")
	}
	asked, _ := url.ParseQuery(s.Calls("GET", "/oauth/authorize")[0].Query)
	if asked.Get("scope") != "read submit" || !strings.HasPrefix(asked.Get("redirect_uri"), "http://127.0.0.1:") {
		t.Error(asked)
	}
	registered := s.Calls("POST", "/api/oauth/register")[0].JSON()
	if registered["client_name"] != "My scanner" {
		t.Error(registered)
	}
	for name, want := range map[string]Config{"read": {ReadOnly: true, Direct: true}, "read submit direct": {Direct: true}} {
		want.Address, want.App, want.Open = s.URL, "x", visit
		k, err := SignIn(t.Context(), want)
		if err != nil || strings.Join(k.Scope, " ") != name {
			t.Error(name, err)
		}
	}
	if err := End(t.Context(), k, nil); err != nil || s.Open() != 2 {
		t.Error(err, s.Open())
	}
}

func TestSignInRefused(t *testing.T) {
	s := start(t)
	s.Refuse = true
	if _, err := SignIn(t.Context(), Config{Address: s.URL, App: "x", Open: visit}); !errors.Is(err, ErrRefused) {
		t.Error(err)
	}
}

func TestSignInNobodyAnswers(t *testing.T) {
	s := start(t)
	var page string
	open := func(address string) error { page = address; return nil }
	if _, err := SignIn(t.Context(), Config{Address: s.URL, App: "x", Open: open, Timeout: 50 * time.Millisecond}); !errors.Is(err, ErrTimeout) {
		t.Error(err)
	}
	u, _ := url.Parse(page)
	if _, err := http.Get(u.Query().Get("redirect_uri")); err == nil {
		t.Error("it still listens")
	}
	ctx, cancel := context.WithCancel(t.Context())
	stop := func(string) error { cancel(); return nil }
	if _, err := SignIn(ctx, Config{Address: s.URL, App: "x", Open: stop}); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

// Any page in the browser can call the listener.
func TestSignInIgnoresOthers(t *testing.T) {
	s := start(t)
	open := func(address string) error {
		u, _ := url.Parse(address)
		back := u.Query().Get("redirect_uri")
		for _, q := range []string{"", "?code=evil", "?code=evil&state=guess", "?error=access_denied"} {
			res, err := http.Get(back + q)
			if err != nil || res.StatusCode != 400 || res.Header.Get("Content-Security-Policy") == "" {
				t.Error(q, res, err)
			}
		}
		req, _ := http.NewRequest("GET", back+"?code=evil&state="+u.Query().Get("state"), nil)
		req.Host = "rebound.example"
		if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 400 {
			t.Error("another host is answered", err)
		}
		return visit(address)
	}
	if _, err := SignIn(t.Context(), Config{Address: s.URL, App: "x", Open: open}); err != nil {
		t.Error(err)
	}
}

func TestSignInChecksWhoAnswers(t *testing.T) {
	for name, change := range map[string]func(url.Values){
		"another iss": func(q url.Values) { q.Set("iss", "https://evil.example") },
		"no iss":      func(q url.Values) { q.Del("iss") },
		"no code":     func(q url.Values) { q.Del("code") },
	} {
		s := start(t)
		open := func(address string) error {
			u, _ := url.Parse(address)
			q := url.Values{"state": {u.Query().Get("state")}, "iss": {s.URL}, "code": {"mcc_x"}}
			change(q)
			return visit(u.Query().Get("redirect_uri") + "?" + q.Encode())
		}
		if _, err := SignIn(t.Context(), Config{Address: s.URL, App: "x", Open: open}); err == nil {
			t.Error(name, "is taken")
		}
		if len(s.Calls("POST", "/api/oauth/token")) != 0 {
			t.Error(name, "and the code was sent on")
		}
	}
}

func TestSignInPasted(t *testing.T) {
	s := start(t)
	pages := make(chan string, 1)
	config := Config{Address: s.URL, App: "x", Open: func(a string) error { pages <- a; return nil }}
	config.Pasted = func(context.Context) (string, error) {
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := client.Get(<-pages)
		if err != nil {
			return "", err
		}
		return " " + res.Header.Get("Location") + "\r\n", nil
	}
	if _, err := SignIn(t.Context(), config); err != nil {
		t.Error(err)
	}
	config.Pasted = func(context.Context) (string, error) { <-pages; return "hello", nil }
	if _, err := SignIn(t.Context(), config); err == nil {
		t.Error("nonsense is taken")
	}
	config.Pasted = func(context.Context) (string, error) {
		<-pages
		return "http://127.0.0.1:1/callback?code=evil&state=other", nil
	}
	if _, err := SignIn(t.Context(), config); err == nil || len(s.Calls("POST", "/api/oauth/token")) != 1 {
		t.Error("an answer to another question is taken")
	}
}

func TestSignInStaysAtTheAddress(t *testing.T) {
	for name, change := range map[string]func(string, map[string]any){
		"another resource": func(p string, m map[string]any) {
			if m["resource"] != nil {
				m["resource"] = "https://pentest.example.com/api/v1"
			}
		},
		"another server": func(p string, m map[string]any) {
			if m["resource"] != nil {
				m["authorization_servers"] = []string{"https://evil.example"}
			}
		},
		"another issuer": func(p string, m map[string]any) { m["issuer"] = "https://evil.example" },
		"another token endpoint": func(p string, m map[string]any) {
			m["token_endpoint"] = "https://evil.example/api/oauth/token"
		},
		"a host that begins the same": func(p string, m map[string]any) {
			m["authorization_endpoint"] = strings.Replace(fmt.Sprint(m["issuer"]), "localhost", "localhost.evil.example", 1) + "/"
		},
		"no PKCE": func(p string, m map[string]any) { m["code_challenge_methods_supported"] = []string{"plain"} },
	} {
		s := start(t)
		s.Metadata = change
		opened := false
		_, err := SignIn(t.Context(), Config{Address: s.URL, App: "x", Open: func(string) error { opened = true; return nil }, Timeout: time.Second})
		if err == nil || opened || errors.Is(err, ErrTimeout) {
			t.Error(name, err)
		}
	}
	s := start(t)
	s.Before = func(w http.ResponseWriter, _ *http.Request) bool { fake.No(w, 404, "Nothing here."); return true }
	if _, err := SignIn(t.Context(), Config{Address: s.URL, App: "x"}); err == nil || !strings.Contains(err.Error(), "NUXT_PUBLIC_ORIGIN") {
		t.Error(err)
	}
	if _, err := SignIn(t.Context(), Config{Address: "http://pentest.example.com", App: "x"}); err == nil {
		t.Error("it signs in without https")
	}
}

func signedIn(t *testing.T, s *fake.Server) *Keys {
	t.Helper()
	k, err := SignIn(t.Context(), Config{Address: s.URL, App: "x", Open: visit})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func renewed(s *fake.Server) int {
	n, _ := s.Renewed()
	return n
}

func TestSource(t *testing.T) {
	s := start(t)
	k := signedIn(t, s)
	store := &Memory{}
	source := NewSource(store, nil)
	if _, err := source.Token(t.Context(), ""); !errors.Is(err, ErrNoKeys) {
		t.Error(err)
	}
	_ = store.Save(k)
	if got, err := source.Token(t.Context(), ""); err != nil || got != k.AccessToken || renewed(s) != 0 {
		t.Error(err, renewed(s))
	}
	source.now = func() time.Time { return k.Expiry.Add(-time.Minute) }
	next, err := source.Token(t.Context(), "")
	if err != nil || next == k.AccessToken || renewed(s) != 1 {
		t.Error(err, renewed(s))
	}
	source.now = time.Now
	kept, _ := store.Load()
	if kept.AccessToken != next || kept.RefreshToken == k.RefreshToken || kept.ClientID != k.ClientID || !kept.Can(Submit) {
		t.Error("the new keys weren't kept whole")
	}
	// The server refused one that looked good.
	if again, err := source.Token(t.Context(), next); err != nil || again == next || renewed(s) != 2 {
		t.Error(err, renewed(s))
	}
	// Somebody else renewed after ours was refused.
	mine, _ := source.Token(t.Context(), "")
	other := NewSource(store, nil)
	theirs, err := other.Token(t.Context(), mine)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := source.Token(t.Context(), mine); err != nil || got != theirs || renewed(s) != 3 {
		t.Error("it renewed what was new", err, renewed(s))
	}
	s.End()
	if _, err := source.Token(t.Context(), theirs); !errors.Is(err, ErrEnded) {
		t.Error(err)
	}
}

// Ctrl C while the keys are renewed must not lose them: the old one is spent.
func TestSourceFinishesWhatItBegan(t *testing.T) {
	s := start(t)
	store := &Memory{}
	_ = store.Save(signedIn(t, s))
	source := NewSource(store, nil)
	source.now = func() time.Time { return time.Now().Add(time.Hour) }
	ctx, cancel := context.WithCancel(t.Context())
	s.Change(func() { s.Before = func(http.ResponseWriter, *http.Request) bool { cancel(); return false } })
	if _, err := source.Token(ctx, ""); err != nil || renewed(s) != 1 {
		t.Error(err)
	}
	s.Change(func() { s.Before = nil })
	if _, err := NewSource(store, nil).Token(t.Context(), ""); err != nil {
		t.Error(err)
	}
}

type fileStore struct{ path string }

func (f fileStore) Load() (*Keys, error) {
	b, err := os.ReadFile(f.path)
	if err != nil {
		return nil, err
	}
	p := strings.Split(string(b), "\n")
	at, _ := time.Parse(time.RFC3339, p[4])
	return &Keys{Address: p[0], ClientID: p[1], AccessToken: p[2], RefreshToken: p[3], Expiry: at}, nil
}

func (f fileStore) Save(k *Keys) error {
	return os.WriteFile(f.path, []byte(strings.Join([]string{k.Address, k.ClientID, k.AccessToken, k.RefreshToken, k.Expiry.Format(time.RFC3339)}, "\n")), 0o600)
}

func (f fileStore) Lock(ctx context.Context) (func(), error) {
	return lockfile.Lock(ctx, f.path+".lock")
}

// Several processes find the same old key at the same moment.
func TestProcessesTakeTurns(t *testing.T) {
	if path := os.Getenv("TEST_KEYS"); path != "" {
		got, err := NewSource(fileStore{path}, nil).Token(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("KEY", got)
		return
	}
	s := start(t)
	k := signedIn(t, s)
	k.Expiry = time.Now().Add(-time.Minute)
	store := fileStore{filepath.Join(t.TempDir(), "keys")}
	if err := store.Save(k); err != nil {
		t.Fatal(err)
	}
	s.Change(func() {
		s.Before = func(http.ResponseWriter, *http.Request) bool { time.Sleep(100 * time.Millisecond); return false }
	})
	var wait sync.WaitGroup
	out := make([]string, 6)
	for i := range out {
		wait.Go(func() {
			cmd := exec.Command(os.Args[0], "-test.run=^TestProcessesTakeTurns$")
			cmd.Env = append(os.Environ(), "TEST_KEYS="+store.path)
			b, err := cmd.CombinedOutput()
			if err != nil {
				t.Error(err, string(b))
			}
			_, rest, _ := strings.Cut(string(b), "KEY ")
			out[i], _, _ = strings.Cut(rest, "\n")
		})
	}
	wait.Wait()
	for _, o := range out {
		if o == "" || o != out[0] {
			t.Error("they have different keys")
		}
	}
	if times, reused := s.Renewed(); times != 1 || reused != 0 {
		t.Error("renewed", times, "reused", reused)
	}
}
