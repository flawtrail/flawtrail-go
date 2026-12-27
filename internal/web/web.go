// Package web has the rules for talking to a Flawtrail that the library and signing in share.
package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Origin reads the address of a Flawtrail as somebody writes or copies it, and returns
// only where it is: https://pentest.example.com.
func Origin(address string) (string, error) {
	s := strings.TrimSpace(address)
	if s == "" {
		return "", errors.New("give the address of your Flawtrail, such as https://pentest.example.com")
	}
	if !strings.Contains(s, "://") {
		host, _, _ := strings.Cut(s, "/")
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		if IsLocal(host) {
			s = "http://" + s
		} else {
			s = "https://" + s
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("%q isn't an address: write it as https://pentest.example.com", address)
	}
	if u.User != nil {
		return "", errors.New("leave the name and password out of the address")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !IsLocal(u.Hostname())) {
		return "", fmt.Errorf("%s://%s isn't safe: findings and keys only go over https, except to this computer", u.Scheme, u.Host)
	}
	host := strings.ToLower(u.Host)
	host = strings.TrimSuffix(host, map[string]string{"https": ":443", "http": ":80"}[u.Scheme])
	return u.Scheme + "://" + host, nil
}

// IsLocal is whether a host is this computer.
func IsLocal(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// NewClient makes a client that checks certificates, with the authorities of this computer and
// those in roots, and that never follows a redirect: it would take the key along.
func NewClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 3 * time.Minute,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		},
	}
}

// Unreachable is when no answer came: no network, a wrong name, a certificate that isn't trusted.
type Unreachable struct {
	// Address is where the call went.
	Address string
	Err     error
}

func (e *Unreachable) Error() string {
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	var dns *net.DNSError
	switch {
	case errors.As(e.Err, &unknown):
		return fmt.Sprintf("the certificate of %s is from an authority this computer doesn't know: add that authority, never skip the check", e.Address)
	case errors.As(e.Err, &name), errors.As(e.Err, &invalid):
		return fmt.Sprintf("the certificate of %s isn't valid for it: %s", e.Address, Plain(lastOf(e.Err).Error()))
	case errors.As(e.Err, &dns) && dns.IsNotFound:
		return fmt.Sprintf("no computer is called %s: check the address and the network", dns.Name)
	case errors.Is(e.Err, io.EOF), errors.Is(e.Err, io.ErrUnexpectedEOF):
		return fmt.Sprintf("%s broke off the connection without an answer", e.Address)
	case errors.Is(e.Err, context.DeadlineExceeded):
		return fmt.Sprintf("%s took too long to answer", e.Address)
	}
	return fmt.Sprintf("can't reach %s: %s", e.Address, Plain(lastOf(e.Err).Error()))
}

func (e *Unreachable) Unwrap() error { return e.Err }

// NotSent is whether nothing went out, so that trying again is always safe.
func (e *Unreachable) NotSent() bool {
	var op *net.OpError
	return errors.As(e.Err, &op) && op.Op == "dial"
}

func lastOf(err error) error {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err
		}
		err = next
	}
}

// Moved is what an answer that sends us elsewhere means.
func Moved(res *http.Response, address string) string {
	to, err := url.Parse(res.Header.Get("Location"))
	if err == nil && to.Host != "" && !strings.EqualFold(to.Scheme+"://"+to.Host, address) {
		return fmt.Sprintf("%s sends you on to %s://%s. If that is your Flawtrail, use that address", address, Plain(to.Scheme), Plain(to.Host))
	}
	return fmt.Sprintf("%s answers with a redirect, so something else stands in front of it, such as a sign-in page of your network", address)
}

// RetryAfter is how long a server asked to wait, or 0.
func RetryAfter(res *http.Response) time.Duration {
	v := res.Header.Get("Retry-After")
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(time.Until(at), 0)
	}
	return 0
}

// ReadAll reads an answer, up to a size no answer has.
func ReadAll(r io.Reader) ([]byte, error) {
	const most = 64 << 20
	b, err := io.ReadAll(io.LimitReader(r, most+1))
	if err == nil && len(b) > most {
		err = errors.New("the answer is too large")
	}
	return b, err
}

// Plain is a text without what a terminal would act on: colours, titles, letters that
// turn the line around. What servers and findings say was written by others.
func Plain(s string) string {
	clean := true
	for _, r := range s {
		if Unprintable(r) {
			clean = false
			break
		}
	}
	if clean && utf8.ValidString(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if Unprintable(r) {
			return -1
		}
		return r
	}, s)
}

// Unprintable is a sign that says something to a terminal instead of showing.
func Unprintable(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	return unicode.IsControl(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x2028 || r == 0x2029
}
