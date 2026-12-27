// Package signin lets somebody sign in to Flawtrail with their browser, for a tool they work
// in, and keeps the keys fresh afterwards.
//
//	keys, err := signin.SignIn(ctx, signin.Config{Address: "https://pentest.example.com", App: "My scanner"})
//	store.Save(keys)
//	client, err := flawtrail.New(keys.Address, flawtrail.WithTokenSource(signin.NewSource(store, nil)))
//
// It is OAuth 2.1: the authorization code with PKCE (S256), a listener on 127.0.0.1 that takes
// one answer, dynamic registration, and refresh tokens that each work once. The package
// keystore keeps the keys in the computer's password store.
package signin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/flawtrail/flawtrail-go/internal/web"
)

// What a key can be good for.
const (
	// Read is reading the engagements that the person chose.
	Read = "read"
	// Submit is handing in findings, evidence, notes, log entries and scans. They wait in triage.
	Submit = "submit"
	// Direct is Write in my name: what is sent is that person's own work.
	Direct = "direct"
)

// Config says who signs in where.
type Config struct {
	// Address is the Flawtrail, such as https://pentest.example.com.
	Address string
	// App is what the tool is called. The person reads it before they press Allow.
	App string
	// Direct asks for Write in my name. The person still has to choose it, so look in
	// [Keys.Scope] for what they gave. Only for a tool that somebody works in, never for an AI agent.
	Direct bool
	// ReadOnly asks for no more than reading.
	ReadOnly bool
	// RootCAs are certificate authorities to trust. Nil: those of the computer.
	RootCAs *x509.CertPool
	// Open shows an address to the person. Nil: in their browser, with [OpenBrowser].
	Open func(address string) error
	// Pasted waits for the address that the browser ended at, for when that runs on another
	// computer and can't reach this one. Nil: only the listener is asked.
	Pasted func(ctx context.Context) (string, error)
	// Timeout is how long to wait for the answer. 0: five minutes.
	Timeout time.Duration
}

// Keys are what signing in gives. They are as good as the person's own access to what they
// chose: keep them in a password store, and out of logs.
type Keys struct {
	// Address is the Flawtrail they are for.
	Address      string    `json:"address"`
	ClientID     string    `json:"clientId"`
	AccessToken  string    `json:"accessToken"`
	RefreshToken string    `json:"refreshToken"`
	Expiry       time.Time `json:"expiry"`
	// Scope is what they are good for: Read, Submit, Direct.
	Scope []string `json:"scope"`
}

// String hides the keys, so that they can't end up in a log by accident.
func (k Keys) String() string { return "keys for " + k.Address + " (hidden)" }

// GoString hides them from %#v too.
func (k Keys) GoString() string { return k.String() }

// Can is whether the keys are good for something.
func (k *Keys) Can(scope string) bool { return slices.Contains(k.Scope, scope) }

// ErrRefused is when the person pressed Don't allow.
var ErrRefused = errors.New("signing in was refused in the browser")

// ErrTimeout is when nobody answered in time.
var ErrTimeout = errors.New("nobody answered in the browser in time: try again")

// ErrEnded is when the keys work no more, because the connection ended. Sign in again.
var ErrEnded = errors.New("this connection has ended: sign in again")

// server is what a Flawtrail says about signing in.
type server struct {
	http         *http.Client
	origin       string
	Issuer       string   `json:"issuer"`
	Authorize    string   `json:"authorization_endpoint"`
	Token        string   `json:"token_endpoint"`
	Register     string   `json:"registration_endpoint"`
	Revoke       string   `json:"revocation_endpoint"`
	Methods      []string `json:"code_challenge_methods_supported"`
	SaysWhoItIs  bool     `json:"authorization_response_iss_parameter_supported"`
	resourceName string
}

// SignIn opens the browser, waits until the person has pressed Allow, and returns the keys.
func SignIn(ctx context.Context, c Config) (*Keys, error) {
	origin, err := web.Origin(c.Address)
	if err != nil {
		return nil, err
	}
	if c.App == "" {
		return nil, errors.New("signin: say in App what the tool is called")
	}
	s, err := discover(ctx, web.NewClient(c.RootCAs), origin)
	if err != nil {
		return nil, err
	}
	wait := c.Timeout
	if wait <= 0 {
		wait = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()

	state, verifier := rand.Text(), rand.Text()+rand.Text()
	l, err := listen(ctx, state)
	if err != nil {
		return nil, err
	}
	defer l.close()

	var client struct {
		ID string `json:"client_id"`
	}
	if err := s.postJSON(ctx, s.Register, map[string]any{
		"client_name": c.App,
		// Without the port, which is another each time.
		"redirect_uris":              []string{"http://127.0.0.1" + callback},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}, &client); err != nil {
		return nil, err
	}

	scope := []string{Read}
	if !c.ReadOnly {
		scope = append(scope, Submit)
		if c.Direct {
			scope = append(scope, Direct)
		}
	}
	challenge := sha256.Sum256([]byte(verifier))
	page := s.Authorize + "?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {client.ID},
		"redirect_uri":          {l.address},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
		"resource":              {s.resourceName},
		"scope":                 {strings.Join(scope, " ")},
		"state":                 {state},
	}.Encode()
	open := c.Open
	if open == nil {
		open = OpenBrowser
	}
	if err := open(page); err != nil {
		return nil, fmt.Errorf("the browser didn't open: %w", err)
	}

	answer, err := l.wait(ctx, c.Pasted)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, ErrTimeout
		}
		return nil, err
	}
	code, err := s.codeIn(answer, state)
	if err != nil {
		return nil, err
	}
	return s.trade(ctx, client.ID, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {l.address},
	})
}

// codeIn checks that an answer is to our question, and from the server we asked.
func (s *server) codeIn(answer url.Values, state string) (string, error) {
	if subtle.ConstantTimeCompare([]byte(answer.Get("state")), []byte(state)) != 1 {
		return "", errors.New("that answer isn't to this question: start again")
	}
	if iss := answer.Get("iss"); (iss != "" || s.SaysWhoItIs) && iss != s.Issuer {
		return "", errors.New("another server answered than the one you asked, so nothing was sent to it: start again")
	}
	switch code := answer.Get("error"); {
	case code == "access_denied":
		return "", ErrRefused
	case code != "":
		return "", fmt.Errorf("signing in didn't work: %s", web.Plain(cut(first(answer.Get("error_description"), code))))
	case answer.Get("code") == "":
		return "", errors.New("the answer has no code in it: start again")
	}
	return answer.Get("code"), nil
}

// discover asks a Flawtrail where to sign in. Everything has to be at the address the person gave.
func discover(ctx context.Context, client *http.Client, origin string) (*server, error) {
	s := &server{http: client, origin: origin}
	var about struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	if err := s.get(ctx, origin+"/.well-known/oauth-protected-resource/api/v1", &about); err != nil {
		return nil, notThere(origin, err)
	}
	if about.Resource != origin+"/api/v1" {
		if own, err := web.Origin(about.Resource); err == nil {
			return nil, fmt.Errorf("the Flawtrail at %s says that its address is %s: sign in there", origin, own)
		}
		return nil, fmt.Errorf("%s doesn't say how to sign in: is it a Flawtrail?", origin)
	}
	s.resourceName = about.Resource
	if !slices.Contains(about.Servers, origin) {
		return nil, fmt.Errorf("%s wants you to sign in somewhere else, which this tool doesn't do", origin)
	}
	if err := s.get(ctx, origin+"/.well-known/oauth-authorization-server", s); err != nil {
		return nil, notThere(origin, err)
	}
	if s.Issuer != origin || !slices.Contains(s.Methods, "S256") {
		return nil, fmt.Errorf("%s doesn't offer a safe way to sign in that this tool knows: update one of them", origin)
	}
	for _, address := range []string{s.Authorize, s.Token, s.Register, s.Revoke} {
		if !strings.HasPrefix(address, origin+"/") {
			return nil, fmt.Errorf("%s wants to send you somewhere else to sign in, so this stops here", origin)
		}
	}
	return s, nil
}

func notThere(origin string, err error) error {
	var answered *Error
	if errors.As(err, &answered) && answered.Status == http.StatusNotFound {
		return fmt.Errorf("%s has no way to sign in from a tool. Check the address. If it is a Flawtrail, it may be older than this tool, or NUXT_PUBLIC_ORIGIN isn't set on the server", origin)
	}
	return err
}

// Error is what the server said no with, while signing in or renewing the keys.
type Error struct {
	// Status is the HTTP status, such as 429 for too many calls.
	Status int
	// Code is the reason as OAuth has it, such as invalid_grant. It can be empty.
	Code string
	// Message is what the server said, in its own words.
	Message string
	// RetryAfter is how long the server asked to wait. Zero when it didn't.
	RetryAfter time.Duration
}

func (e *Error) Error() string { return e.Message }

func (s *server) get(ctx context.Context, address string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	return s.send(req, out)
}

func (s *server) postJSON(ctx context.Context, address string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(string(b)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return s.send(req, out)
}

func (s *server) postForm(ctx context.Context, address string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return s.send(req, out)
}

func (s *server) send(req *http.Request, out any) error {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "flawtrail-go")
	res, err := s.http.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return &web.Unreachable{Address: s.origin, Err: err}
	}
	defer res.Body.Close()
	body, err := web.ReadAll(res.Body)
	if err != nil {
		return &web.Unreachable{Address: s.origin, Err: err}
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return errors.New(web.Moved(res, s.origin))
	}
	if res.StatusCode >= 400 {
		var no struct {
			Code    string `json:"error"`
			Text    string `json:"error_description"`
			Message string `json:"statusMessage"`
		}
		// Other routes have true for error, not a text. The rest is still read then.
		_ = json.Unmarshal(body, &no)
		return &Error{Status: res.StatusCode, Code: no.Code, Message: web.Plain(cut(first(no.Text, no.Message, no.Code, http.StatusText(res.StatusCode)))), RetryAfter: web.RetryAfter(res)}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%s doesn't answer like a Flawtrail: check the address", s.origin)
	}
	return nil
}

// trade gives a code or a refresh token for keys.
func (s *server) trade(ctx context.Context, clientID string, form url.Values) (*Keys, error) {
	form.Set("client_id", clientID)
	form.Set("resource", s.resourceName)
	var t struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Type    string `json:"token_type"`
		Expires int64  `json:"expires_in"`
		Scope   string `json:"scope"`
	}
	if err := s.postForm(ctx, s.Token, form, &t); err != nil {
		return nil, err
	}
	if t.Access == "" || t.Refresh == "" || !strings.EqualFold(t.Type, "bearer") {
		return nil, fmt.Errorf("%s gave no keys that this tool knows: update one of them", s.origin)
	}
	return &Keys{Address: s.origin, ClientID: clientID, AccessToken: t.Access, RefreshToken: t.Refresh, Expiry: time.Now().Add(time.Duration(t.Expires) * time.Second).UTC().Truncate(time.Second), Scope: strings.Fields(t.Scope)}, nil
}

// serverOf is the server of keys that we have, without asking it where everything is.
func serverOf(k *Keys, roots *x509.CertPool) (*server, error) {
	origin, err := web.Origin(k.Address)
	if err != nil {
		return nil, err
	}
	return &server{http: web.NewClient(roots), origin: origin, resourceName: origin + "/api/v1", Token: origin + "/api/oauth/token", Revoke: origin + "/api/oauth/revoke"}, nil
}

// End ends the connection at the server, for all who have its keys.
func End(ctx context.Context, k *Keys, roots *x509.CertPool) error {
	s, err := serverOf(k, roots)
	if err != nil {
		return err
	}
	var out struct{}
	return s.postForm(ctx, s.Revoke, url.Values{"client_id": {k.ClientID}, "token": {k.RefreshToken}}, &out)
}

func first(texts ...string) string {
	for _, t := range texts {
		if t != "" {
			return t
		}
	}
	return ""
}

func cut(s string) string {
	if r := []rune(s); len(r) > 400 {
		return string(r[:400]) + "…"
	}
	return s
}
