// Package keystore keeps the keys from signing in where the computer keeps its passwords: the
// Credential Manager of Windows, the Keychain of macOS, and the Secret Service of Linux.
package keystore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/flawtrail/flawtrail-go/internal/lockfile"
	"github.com/flawtrail/flawtrail-go/signin"
)

// Store is a [signin.Store] in the computer's password store.
type Store struct {
	service, name string
	lock          string
}

// ErrUnavailable is when the computer has no password store that works, such as a server
// without a desktop.
var ErrUnavailable = errors.New("this computer has no password store that works")

// New makes a store. service is what the tool is called, name which of its connections this is.
// lock is a file that is made to keep two processes from renewing at the same time: every
// process that uses the same name needs the same file.
func New(service, name, lock string) *Store {
	return &Store{service: service, name: name, lock: lock}
}

// Load returns the keys, or [signin.ErrNoKeys].
func (s *Store) Load() (*signin.Keys, error) {
	text, err := Get(s.service, s.name)
	if err != nil {
		return nil, err
	}
	var k signin.Keys
	if err := json.Unmarshal([]byte(text), &k); err != nil {
		// Without what is in it: that is a key.
		return nil, errors.New("the entry in the password store can't be read: sign in again")
	}
	return &k, nil
}

// Save keeps the keys.
func (s *Store) Save(k *signin.Keys) error {
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return Set(s.service, s.name, string(b))
}

// Delete forgets the keys. That there were none is no error.
func (s *Store) Delete() error { return Delete(s.service, s.name) }

// Lock keeps other processes from renewing the keys.
func (s *Store) Lock(ctx context.Context) (func(), error) { return lockfile.Lock(ctx, s.lock) }

// Get reads another secret of the tool, or returns [signin.ErrNoKeys].
func Get(service, name string) (string, error) {
	text, err := keyring.Get(service, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", signin.ErrNoKeys
	}
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return text, nil
}

// Set keeps another secret of the tool.
func Set(service, name, secret string) error {
	if err := keyring.Set(service, name, secret); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return nil
}

// Delete forgets a secret. That there was none is no error.
func Delete(service, name string) error {
	if err := keyring.Delete(service, name); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return nil
}

// File is a [signin.Store] in a plain file, for a computer without a password store. Whoever can
// read the file can use the keys, so choose it only with your eyes open.
type File struct{ path string }

// NewFile makes a store in a file.
func NewFile(path string) *File { return &File{path} }

// Load returns the keys, or [signin.ErrNoKeys].
func (f *File) Load() (*signin.Keys, error) {
	b, err := os.ReadFile(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, signin.ErrNoKeys
	}
	if err != nil {
		return nil, err
	}
	var k signin.Keys
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("%s can't be read: sign in again", f.path)
	}
	return &k, nil
}

// Save keeps the keys, in a file that only you can read.
func (f *File) Save(k *signin.Keys) error {
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return WriteFile(f.path, b)
}

// Delete removes the file.
func (f *File) Delete() error {
	if err := os.Remove(f.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Lock keeps other processes from renewing the keys.
func (f *File) Lock(ctx context.Context) (func(), error) {
	return lockfile.Lock(ctx, f.path+".lock")
}

// WriteFile writes a file that only you can read, whole or not at all.
func WriteFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// Made with the rights 0600.
	t, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	if _, err := t.Write(b); err != nil {
		_ = t.Close()
		return err
	}
	if err := t.Sync(); err != nil {
		_ = t.Close()
		return err
	}
	if err := t.Close(); err != nil {
		return err
	}
	// Windows says no while somebody else reads the old one, which takes a moment.
	for try := 0; ; try++ {
		if err = os.Rename(t.Name(), path); err == nil || try == 40 || runtime.GOOS != "windows" {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
}
