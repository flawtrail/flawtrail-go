package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPlain(t *testing.T) {
	for in, want := range map[string]string{
		"as it is\n\tÆØÅ 🙂":               "as it is\n\tÆØÅ 🙂",
		"\x1b[31mred\x1b[0m":              "[31mred[0m",
		"\x1b]0;title\x07":                "]0;title",
		"a\u202egnp.exe\u2066 \u009b1m\r": "agnp.exe 1m",
	} {
		if got := Plain(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestCertificatesAreChecked(t *testing.T) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	defer s.Close()
	_, err := NewClient(nil).Get(s.URL)
	lost := &Unreachable{Address: s.URL, Err: err}
	if err == nil || lost.NotSent() || !strings.Contains(lost.Error(), "authority this computer doesn't know") {
		t.Error(lost)
	}
	res, err := NewClient(s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs).Get(s.URL)
	if err != nil || res.StatusCode != 404 {
		t.Error(err)
	}
}
