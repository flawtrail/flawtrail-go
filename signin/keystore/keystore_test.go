package keystore

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/flawtrail/flawtrail-go/signin"
)

type store interface {
	signin.Store
	Delete() error
}

func TestStores(t *testing.T) {
	keyring.MockInit()
	path := filepath.Join(t.TempDir(), "new", "keys.json")
	for name, s := range map[string]store{
		"password store": New("flawtrail-test", "one", filepath.Join(t.TempDir(), "lock")),
		"file":           NewFile(path),
	} {
		if _, err := s.Load(); !errors.Is(err, signin.ErrNoKeys) {
			t.Error(name, err)
		}
		k := &signin.Keys{Address: "https://pentest.example.com", ClientID: strings.Repeat("c", 200), AccessToken: "mca_a", RefreshToken: "mcr_b", Expiry: time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC), Scope: []string{"read", "submit"}}
		for range 2 {
			if err := s.Save(k); err != nil {
				t.Fatal(name, err)
			}
		}
		got, err := s.Load()
		if err != nil || got.AccessToken != "mca_a" || got.RefreshToken != "mcr_b" || !got.Expiry.Equal(k.Expiry) || !got.Can("submit") {
			t.Error(name, err)
		}
		unlock, err := s.Lock(t.Context())
		if err != nil {
			t.Fatal(name, err)
		}
		unlock()
		for range 2 {
			if err := s.Delete(); err != nil {
				t.Error(name, err)
			}
		}
		if _, err := s.Load(); !errors.Is(err, signin.ErrNoKeys) {
			t.Error(name, err)
		}
	}
	_ = NewFile(path).Save(&signin.Keys{})
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Error(info, err)
	}
}

func TestBroken(t *testing.T) {
	keyring.MockInit()
	_ = keyring.Set("flawtrail-test", "one", "secret{")
	if _, err := New("flawtrail-test", "one", "").Load(); err == nil || strings.Contains(err.Error(), "secret") {
		t.Error(err)
	}
	keyring.MockInitWithError(errors.New("no bus"))
	defer keyring.MockInit()
	if err := New("flawtrail-test", "one", "").Save(&signin.Keys{}); !errors.Is(err, ErrUnavailable) {
		t.Error(err)
	}
	if _, err := New("flawtrail-test", "one", "").Load(); !errors.Is(err, ErrUnavailable) {
		t.Error(err)
	}
}
