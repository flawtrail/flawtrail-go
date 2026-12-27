package signin

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

const callback = "/callback"

// listener waits on this computer for the one answer that the browser brings.
type listener struct {
	address string
	server  *http.Server
	answers chan url.Values
	done    sync.WaitGroup
}

var page = template.Must(template.New("").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{.Title}}</title>
<style>:root{color-scheme:light dark}body{font:16px/1.5 system-ui,sans-serif;max-width:28rem;margin:20vh auto 0;padding:0 1.5rem}h1{font-size:1.25rem;margin:0 0 .5rem}p{margin:0;opacity:.75}</style></head>
<body><h1>{{.Title}}</h1><p>{{.Text}}</p></body></html>
`))

func listen(ctx context.Context, state string) (*listener, error) {
	var config net.ListenConfig
	on, err := config.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("this tool can't listen on 127.0.0.1, where the browser brings the answer: %w", err)
	}
	host := on.Addr().String()
	l := &listener{address: "http://" + host + callback, answers: make(chan url.Values, 1)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+callback, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// Any page in the browser can call this. Only the one that knows the state is the answer.
		if r.Host != host || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			show(w, http.StatusBadRequest, "This isn't the answer", "Go back to the tool you started from, and start again there.")
			return
		}
		select {
		case l.answers <- q:
		default:
			show(w, http.StatusGone, "This was answered already", "You can close this page.")
			return
		}
		if q.Get("error") != "" {
			show(w, http.StatusOK, "Not connected", "The tool got no access. You can close this page.")
			return
		}
		show(w, http.StatusOK, "Connected", "Go back to the tool. You can close this page.")
	})
	l.server = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 32 << 10}
	l.done.Go(func() { _ = l.server.Serve(on) })
	return l, nil
}

func show(w http.ResponseWriter, status int, title, text string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Connection", "close")
	w.WriteHeader(status)
	_ = page.Execute(w, map[string]string{"Title": title, "Text": text})
}

// wait returns the answer, from the browser or as the person pasted it.
func (l *listener) wait(ctx context.Context, pasted func(context.Context) (string, error)) (url.Values, error) {
	type result struct {
		values url.Values
		err    error
	}
	typed := make(chan result, 1)
	if pasted != nil {
		go func() {
			text, err := pasted(ctx)
			if err != nil {
				// Nothing to paste from, such as a closed input. The browser can still answer.
				return
			}
			u, err := url.Parse(strings.TrimSpace(text))
			if err != nil || u.RawQuery == "" {
				typed <- result{err: errors.New("that isn't the address the browser ended at: it starts with " + l.address + "?")}
				return
			}
			typed <- result{values: u.Query()}
		}()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case q := <-l.answers:
		return q, nil
	case r := <-typed:
		return r.values, r.err
	}
}

func (l *listener) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The page that says it worked is still on its way.
	if l.server.Shutdown(ctx) != nil {
		_ = l.server.Close()
	}
	l.done.Wait()
}

// OpenBrowser shows an address in the person's browser.
func OpenBrowser(address string) error {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("that isn't an address for a browser")
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u.String())
	case "darwin":
		cmd = exec.Command("open", u.String())
	default:
		cmd = exec.Command("xdg-open", u.String())
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
