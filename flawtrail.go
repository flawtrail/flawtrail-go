// Package flawtrail talks to the REST API of Flawtrail, the open source platform for
// pentest reporting (https://github.com/flawtrail/flawtrail).
//
//	client, err := flawtrail.New("https://pentest.example.com", flawtrail.WithToken(os.Getenv("FLAWTRAIL_TOKEN")))
//	engagements, err := client.Engagements(ctx, flawtrail.EngagementQuery{})
//
// There are two ways in. A script or a pipeline uses the API key of an agent. A tool that
// somebody works in lets them sign in with the browser: that is the package signin.
//
// Findings are secret. The client only talks to the address you gave, over https (http
// works only to this computer), checks certificates, and never follows a redirect.
package flawtrail

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/flawtrail/flawtrail-go/internal/web"
)

//go:generate go run ./internal/openapi

// Version is the version of this library, and of the command line tool.
const Version = "0.3.0"

// maxWait is the longest that a call waits before it tries again. When the server asks for
// more, the call fails at once, and says how long.
const maxWait = 30 * time.Second

// Client talks to one Flawtrail. It is safe to use from several goroutines.
type Client struct {
	origin  string
	http    *http.Client
	keys    TokenSource
	agent   string
	retries int
	roots   *x509.CertPool
	// sleep waits before trying again. Tests don't.
	sleep func(context.Context, time.Duration) error
}

// TokenSource gives the key for a call.
type TokenSource interface {
	// Token returns a key that works now. refused is one that the server just refused, or
	// empty: then the same key is no use, and one that can be renewed should be.
	Token(ctx context.Context, refused string) (string, error)
}

type fixedToken string

func (t fixedToken) Token(context.Context, string) (string, error) { return string(t), nil }

// Option changes how a [Client] works.
type Option func(*Client)

// WithToken uses the API key of an agent (sk_…), made under Settings → Agents and API keys.
func WithToken(token string) Option {
	return func(c *Client) { c.keys = fixedToken(strings.TrimSpace(token)) }
}

// WithTokenSource uses keys that change, such as those of the package signin.
func WithTokenSource(s TokenSource) Option { return func(c *Client) { c.keys = s } }

// WithRootCAs trusts these certificate authorities. Start from [x509.SystemCertPool] to keep
// those of the computer. Certificates are always checked.
func WithRootCAs(pool *x509.CertPool) Option { return func(c *Client) { c.roots = pool } }

// WithUserAgent says which program is calling, before the name of this library.
func WithUserAgent(name string) Option {
	return func(c *Client) { c.agent = name + " " + c.agent }
}

// WithRetries sets how often a call is tried again after it failed, 3 by default. Only calls
// that do no harm twice are: those that read, those with a key, and those that never arrived.
func WithRetries(n int) Option { return func(c *Client) { c.retries = max(n, 0) } }

// New makes a client for the Flawtrail at an address, such as https://pentest.example.com.
func New(address string, options ...Option) (*Client, error) {
	origin, err := web.Origin(address)
	if err != nil {
		return nil, fmt.Errorf("flawtrail: %w", err)
	}
	c := &Client{origin: origin, agent: "flawtrail-go/" + Version, retries: 3, sleep: sleep}
	for _, o := range options {
		o(c)
	}
	if c.keys == nil || c.keys == fixedToken("") {
		return nil, errors.New("flawtrail: there is no key: use WithToken or WithTokenSource")
	}
	c.http = web.NewClient(c.roots)
	return c, nil
}

// Address is where the client's Flawtrail is.
func (c *Client) Address() string { return c.origin }

// Error is what the server said no with.
type Error struct {
	// Status is the HTTP status: 400 something in the call is wrong, 401 the key doesn't work,
	// 403 it may not do this, 404 it doesn't exist or is out of reach, 409 it takes no changes
	// any more, 429 too many calls.
	Status int
	// Message is what the server said, in its own words.
	Message string
	// Method and Path are the call.
	Method, Path string
	// RetryAfter is how long the server asked to wait. Zero when it didn't: a Flawtrail up to
	// 0.1.0-beta.11 never says, and lets you in again after a minute.
	RetryAfter time.Duration
	// Data is what the server sent along, as JSON. See [Changed].
	Data json.RawMessage
}

// Changed is whether an error says that somebody changed a finding, a report or a section since
// you read it. Nothing was written then. now is what it says now, as JSON.
func Changed(err error) (now json.RawMessage, changed bool) {
	var e *Error
	var data struct {
		Code string
		Now  json.RawMessage
	}
	if !errors.As(err, &e) || e.Status != http.StatusConflict || json.Unmarshal(e.Data, &data) != nil || data.Code != "changed" {
		return nil, false
	}
	return data.Now, true
}

func (e *Error) Error() string {
	return fmt.Sprintf("flawtrail: %s %s: %d %s", e.Method, e.Path, e.Status, e.Message)
}

// Unreachable is the error when no answer came.
type Unreachable = web.Unreachable

// StatusOf returns the HTTP status that an error came with, or 0.
func StatusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// call is one request.
type call struct {
	method string
	path   string
	query  url.Values
	// body is sent as JSON.
	body any
	// stream is sent instead of body. It is asked for again for each try.
	stream func() (io.Reader, error)
	// key replaces the client's own.
	key string
	// type of the stream.
	contentType string
	// size of the stream, when it is known.
	size int64
	// again is whether sending it twice does no more than once.
	again bool
}

// do makes a call and reads the answer into out. It returns the status.
func (c *Client) do(ctx context.Context, r call, out any) (int, error) {
	r.again = r.again || r.method == http.MethodGet
	var sent []byte
	if r.body != nil {
		var err error
		if sent, err = json.Marshal(r.body); err != nil {
			return 0, fmt.Errorf("flawtrail: %w", err)
		}
	}
	key, renewed := r.key, r.key != ""
	if key == "" {
		var err error
		if key, err = c.keys.Token(ctx, ""); err != nil {
			return 0, err
		}
	}
	for try := 0; ; try++ {
		status, wait, err := c.once(ctx, r, sent, key, out)
		if err == nil {
			return status, nil
		}
		if status == http.StatusUnauthorized && !renewed {
			renewed = true
			next, renewErr := c.keys.Token(ctx, key)
			if renewErr != nil {
				return status, renewErr
			}
			if next == key {
				return status, err
			}
			key = next
			try--
			continue
		}
		if try >= c.retries || !worthTrying(r, status, err) || wait > maxWait || ctx.Err() != nil {
			return status, err
		}
		if wait == 0 {
			wait = 500 * time.Millisecond << min(try, 5)
			wait += rand.N(wait / 2)
		}
		// No use in waiting for a try that comes too late.
		if end, ok := ctx.Deadline(); ok && time.Until(end) < wait {
			return status, err
		}
		if stop := c.sleep(ctx, wait); stop != nil {
			return status, err
		}
	}
}

// worthTrying is whether a second time could go better, and can't do anything twice.
func worthTrying(r call, status int, err error) bool {
	var lost *Unreachable
	if errors.As(err, &lost) {
		return r.again || lost.NotSent()
	}
	switch status {
	case http.StatusTooManyRequests:
		// It is refused before anything is done.
		return true
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return r.again
	}
	return false
}

var errOnlyOnce = errors.New("flawtrail: this can't be sent again, because it was read from a stream")

func (c *Client) once(ctx context.Context, r call, sent []byte, key string, out any) (int, time.Duration, error) {
	var body io.Reader
	contentType := "application/json"
	switch {
	case r.stream != nil:
		s, err := r.stream()
		if err != nil {
			return 0, 0, err
		}
		body, contentType = s, r.contentType
	case r.body != nil:
		body = bytes.NewReader(sent)
	}
	address := c.origin + r.path
	if len(r.query) > 0 {
		address += "?" + r.query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, r.method, address, body)
	if err != nil {
		return 0, 0, fmt.Errorf("flawtrail: %w", err)
	}
	if r.stream != nil && r.size > 0 {
		req.ContentLength = r.size
	}
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("User-Agent", c.agent)
	res, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return 0, 0, err
		}
		var unread *readError
		if errors.As(err, &unread) {
			return 0, 0, unread
		}
		return 0, 0, &Unreachable{Address: c.origin, Err: err}
	}
	defer res.Body.Close()
	answer, err := web.ReadAll(res.Body)
	if err != nil {
		return 0, 0, &Unreachable{Address: c.origin, Err: err}
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var more struct {
			Data json.RawMessage `json:"data"`
		}
		_ = json.Unmarshal(answer, &more)
		e := &Error{Status: res.StatusCode, Message: said(res, answer, c.origin), Method: r.method, Path: r.path, RetryAfter: web.RetryAfter(res), Data: more.Data}
		return res.StatusCode, e.RetryAfter, e
	}
	if out == nil {
		return res.StatusCode, 0, nil
	}
	if file, ok := out.(*[]byte); ok {
		*file = answer
		return res.StatusCode, 0, nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return res.StatusCode, 0, fmt.Errorf("flawtrail: %s doesn't answer like a Flawtrail (%s %s): %w", c.origin, r.method, r.path, err)
	}
	return res.StatusCode, 0, nil
}

// said is what the server said went wrong.
func said(res *http.Response, answer []byte, origin string) string {
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return web.Moved(res, origin)
	}
	var e struct {
		StatusMessage string `json:"statusMessage"`
		Message       string `json:"message"`
	}
	_ = json.Unmarshal(answer, &e)
	// The status line has no letters outside ASCII. The message still has them.
	if e.Message != "" && ascii(e.Message) == e.StatusMessage {
		return e.Message
	}
	if e.StatusMessage != "" {
		return e.StatusMessage
	}
	if e.Message != "" {
		return e.Message
	}
	return http.StatusText(res.StatusCode)
}

func ascii(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || (r >= ' ' && r <= '~') {
			return r
		}
		return -1
	}, s)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// at writes a path with ids in it.
func at(format string, ids ...string) string {
	escaped := make([]any, len(ids))
	for i, id := range ids {
		escaped[i] = url.PathEscape(id)
	}
	return fmt.Sprintf(format, escaped...)
}

func get[T any](ctx context.Context, c *Client, path string, query url.Values) (T, error) {
	var out T
	_, err := c.do(ctx, call{method: http.MethodGet, path: path, query: query}, &out)
	return out, err
}

func post[T any](ctx context.Context, c *Client, path string, body any, again bool) (T, error) {
	var out T
	_, err := c.do(ctx, call{method: http.MethodPost, path: path, body: body, again: again}, &out)
	return out, err
}

// Me is who a key belongs to.
type Me struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Kind is agent, or human for somebody's own API key.
	Kind string `json:"kind"`
	Role struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	} `json:"role"`
	Permissions []string `json:"permissions"`
	Token       struct {
		ID string `json:"id"`
		// Scope is read or write.
		Scope string `json:"scope"`
		// May is what it can do besides reading: findings, report, log, imports, engagements and
		// themes. Nil from a Flawtrail up to 0.1.0-beta.14, which has only read and write.
		May []string `json:"may"`
		// EngagementIDs are the ones it was made for. Nil: all that its owner can write in.
		EngagementIDs []string `json:"engagementIds"`
	} `json:"token"`
	// Connection is there when somebody signed in with the browser.
	Connection *Connection `json:"connection"`
}

// Connection is an app that somebody let in by signing in.
type Connection struct {
	// App is what the app called itself.
	App    string `json:"app"`
	Person struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"person"`
	// Everywhere is whether it reaches all they can write in, or only what they chose.
	Everywhere bool `json:"everywhere"`
	// Direct is whether they chose Write in my name.
	Direct bool `json:"direct"`
	// EndsAt is when it ends by itself. Nil when it never does.
	EndsAt *time.Time `json:"endsAt"`
}

// Me says who the key belongs to and what it may do.
func (c *Client) Me(ctx context.Context) (*Me, error) {
	return get[*Me](ctx, c, "/api/v1/me", nil)
}

// OpenAPI returns the server's own description of its API, as an OpenAPI file.
func (c *Client) OpenAPI(ctx context.Context) (json.RawMessage, error) {
	return get[json.RawMessage](ctx, c, "/api/openapi", nil)
}
