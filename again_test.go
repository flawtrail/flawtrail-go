package flawtrail

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A server that is busy says so before it has read what is sent. The try after that has to send
// all of it again, whatever the first one is still doing.
func TestWhatIsSentAgainIsWhole(t *testing.T) {
	content := strings.Repeat("0123456789abcdef", 200_000)
	var calls atomic.Int32
	var got atomic.Value
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1)%2 == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, `{"statusCode":429,"message":"Too many"}`, http.StatusTooManyRequests)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got.Store(string(b))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer s.Close()
	c, err := New(s.URL, WithToken("x"))
	if err != nil {
		t.Fatal(err)
	}
	// As when a sign-in has expired: the next try comes at once.
	c.sleep = func(context.Context, time.Duration) error { return nil }
	for range 40 {
		if _, err := c.ImportScan(t.Context(), "e", Scan{FileName: "x", Content: strings.NewReader(content)}); err != nil {
			t.Fatal(err)
		}
		var body struct{ Content string }
		if err := json.Unmarshal([]byte(got.Load().(string)), &body); err != nil || body.Content != content {
			t.Fatalf("%d of %d arrived: %v", len(body.Content), len(content), err)
		}
	}
}
