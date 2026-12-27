package signin

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Store keeps the keys of one connection between runs. The package keystore has one that uses
// the computer's password store.
type Store interface {
	// Load returns the keys, or [ErrNoKeys].
	Load() (*Keys, error)
	Save(*Keys) error
	// Lock keeps other processes, and other users of the store in this one, from renewing the
	// keys at the same time, until unlock is called.
	Lock(ctx context.Context) (unlock func(), err error)
}

// ErrNoKeys is when a store has none.
var ErrNoKeys = errors.New("you aren't signed in")

// early is how long before their end keys are renewed, so that none ends on its way.
const early = 2 * time.Minute

// Source gives keys that work, and renews them when they are about to end. It is a
// TokenSource for a client of the package flawtrail, and safe for several goroutines.
//
// Each refresh token works once, and using one twice ends the connection. So a source takes the
// lock of the store and looks again before it renews: another process may just have done that.
type Source struct {
	store Store
	roots *x509.CertPool

	mu   sync.Mutex
	keys *Keys
	now  func() time.Time
}

// NewSource makes a source for the keys in a store. roots are certificate authorities to trust,
// nil for those of the computer.
func NewSource(store Store, roots *x509.CertPool) *Source {
	return &Source{store: store, roots: roots, now: time.Now}
}

func (s *Source) works(k *Keys, refused string) bool {
	return k != nil && k.AccessToken != refused && s.now().Before(k.Expiry.Add(-early))
}

// Token returns a key that works now. See the TokenSource of the package flawtrail.
func (s *Source) Token(ctx context.Context, refused string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.works(s.keys, refused) {
		return s.keys.AccessToken, nil
	}
	k, err := s.store.Load()
	if err != nil {
		return "", err
	}
	if s.works(k, refused) {
		s.keys = k
		return k.AccessToken, nil
	}
	unlock, err := s.store.Lock(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()
	if k, err = s.store.Load(); err != nil {
		return "", err
	}
	if !s.works(k, refused) {
		if k, err = s.renew(ctx, k); err != nil {
			return "", err
		}
	}
	s.keys = k
	return k.AccessToken, nil
}

// renew trades the refresh token. Once that has begun it goes on, also when the person presses
// Ctrl C: the server has spent the old token then, and the new one must be kept.
func (s *Source) renew(ctx context.Context, k *Keys) (*Keys, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	server, err := serverOf(k, s.roots)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	next, err := server.trade(ctx, k.ClientID, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {k.RefreshToken}})
	var no *Error
	if errors.As(err, &no) && (no.Code == "invalid_grant" || no.Code == "invalid_client" || no.Status == http.StatusUnauthorized) {
		return nil, ErrEnded
	}
	if err != nil {
		return nil, err
	}
	if err := s.store.Save(next); err != nil {
		// The old one is spent, so there is no way back.
		return nil, fmt.Errorf("the new keys couldn't be kept, so sign in again: %w", err)
	}
	return next, nil
}

// Memory is a store for a program that forgets the keys when it ends.
type Memory struct {
	mu   sync.Mutex
	lock sync.Mutex
	keys *Keys
}

// Load returns the keys.
func (m *Memory) Load() (*Keys, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keys == nil {
		return nil, ErrNoKeys
	}
	k := *m.keys
	return &k, nil
}

// Save keeps the keys.
func (m *Memory) Save(k *Keys) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := *k
	m.keys = &kept
	return nil
}

// Lock waits its turn.
func (m *Memory) Lock(context.Context) (func(), error) {
	m.lock.Lock()
	return m.lock.Unlock, nil
}
