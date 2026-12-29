package cli

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/lockfile"
	"github.com/flawtrail/flawtrail-go/internal/web"
	"github.com/flawtrail/flawtrail-go/signin"
	"github.com/flawtrail/flawtrail-go/signin/keystore"
)

// service is what the tool is called in the computer's password store.
const service = "flawtrail"

// paths are the folders that the tool keeps something in.
type paths struct {
	// config has the settings, state what comes and goes.
	config, state string
	// own is set when FLAWTRAIL_HOME says where: its keys have names of their own then.
	own string
}

func (a *app) where() (paths, error) {
	if a.paths.config != "" {
		return a.paths, nil
	}
	if home := a.env("FLAWTRAIL_HOME"); home != "" {
		home, err := filepath.Abs(home)
		a.paths = paths{home, home, home}
		return a.paths, err
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return paths{}, fmt.Errorf("there is no place for settings: %w. Say one in FLAWTRAIL_HOME", err)
	}
	state := config
	switch runtime.GOOS {
	case "windows":
		if local := a.env("LOCALAPPDATA"); local != "" {
			state = local
		}
	case "linux", "freebsd", "openbsd", "netbsd":
		if state = a.env("XDG_STATE_HOME"); state == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return paths{}, err
			}
			state = filepath.Join(home, ".local", "state")
		}
	}
	a.paths = paths{config: filepath.Join(config, "flawtrail"), state: filepath.Join(state, "flawtrail")}
	return a.paths, nil
}

func (p paths) settings() string { return filepath.Join(p.config, "config.json") }
func (p paths) patterns() string { return filepath.Join(p.config, "patterns.txt") }
func (p paths) kept() string     { return filepath.Join(p.state, "kept") }
func (p paths) keys(server string) string {
	return filepath.Join(p.state, "keys-"+url.QueryEscape(server)+".json")
}
func (p paths) lock(name string) string {
	return filepath.Join(p.state, "locks", url.QueryEscape(name)+".lock")
}

// entry is the name of a secret in the password store.
func (p paths) entry(name string) string {
	if p.own != "" {
		return name + " in " + p.own
	}
	return name
}

func (a *app) filesHelp() string {
	p, err := a.where()
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf(`What the tool keeps on this computer:

  the keys from signing in
      in the password store of this computer, under the name flawtrail. Only when you
      sign in with --plain-file they are in a file, which whoever reads your files can use:
      %s
  the addresses of your servers
      %s
  patterns of your own for what to hide, if you make that file (see help secrets)
      %s
  entries for the activity log that couldn't be sent yet, for your eyes only. They are
  encrypted when the password store works
      %s
  how far you read with flawtrail changes: nothing secret
      %s
  which engagement a folder belongs to: nothing secret
      .flawtrail in that folder
  which report theme a folder has: nothing secret
      .flawtrail-theme in that folder

Set FLAWTRAIL_HOME to have all but the last two in a folder of your choice.
flawtrail logout forgets the keys, and ends them at the server too.`,
		filepath.Join(p.state, "keys-….json"), p.settings(), p.patterns(), p.kept(), p.seen())
}

// server is a Flawtrail that somebody signed in to.
type server struct {
	Address string `json:"address"`
	// CAFile has certificate authorities to trust for it too.
	CAFile string `json:"caFile,omitempty"`
	// PlainFile is whether its keys are in a file, because the person chose that.
	PlainFile bool `json:"plainFile,omitempty"`
}

type settings struct {
	// Default is the server that was signed in to last.
	Default string            `json:"default,omitempty"`
	Servers map[string]server `json:"servers"`
}

func (a *app) settings() (*settings, error) {
	p, err := a.where()
	if err != nil {
		return nil, err
	}
	s := &settings{Servers: map[string]server{}}
	b, err := os.ReadFile(p.settings())
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("%s can't be read: %w. Correct it, or delete it and sign in again", p.settings(), err)
	}
	return s, nil
}

// change changes the settings, one process at a time.
func (a *app) change(ctx context.Context, edit func(*settings)) error {
	p, err := a.where()
	if err != nil {
		return err
	}
	unlock, err := lockfile.Lock(ctx, p.lock("settings"))
	if err != nil {
		return err
	}
	defer unlock()
	s, err := a.settings()
	if err != nil {
		return err
	}
	edit(s)
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return keystore.WriteFile(p.settings(), append(b, '\n'))
}

var serverName = regexp.MustCompile(`^[a-z0-9\[][a-z0-9._:\[\]-]{0,99}$`)

// store is where the keys of a server are.
type store interface {
	signin.Store
	Delete() error
}

func (a *app) store(name string, s server) (store, error) {
	p, err := a.where()
	if err != nil {
		return nil, err
	}
	if s.PlainFile {
		return keystore.NewFile(p.keys(name)), nil
	}
	return keystore.New(service, p.entry(name), p.lock("keys-"+name)), nil
}

// authorities are those of this computer and those in a file. Nil without a file.
func (a *app) authorities(file string) (*x509.CertPool, error) {
	if file == "" {
		file = a.env("FLAWTRAIL_CA_FILE")
	}
	if file == "" {
		return nil, nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fail(exitUsage, "the file with certificate authorities can't be read: %v", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil, fail(exitUsage, "%s has no certificates in it. It needs them as PEM, with BEGIN CERTIFICATE", file)
	}
	return pool, nil
}

// session is the server that a command talks to.
type session struct {
	// name is what you call it. Empty when FLAWTRAIL_URL and FLAWTRAIL_TOKEN say it all.
	name    string
	address string
	client  *flawtrail.Client
	store   store
	roots   *x509.CertPool
}

// folder is what .flawtrail says about the folder it is in.
type folder struct {
	Server     string `json:"server,omitempty"`
	Engagement string `json:"engagement"`
	Code       string `json:"code"`
	// Source is the address you test from.
	Source string `json:"source,omitempty"`

	path string
}

const folderFile = ".flawtrail"

// folder finds the file for the folder we are in, there or in one above. Nil when there is none.
func (a *app) folder() (*folder, error) {
	for dir := a.dir; ; dir = filepath.Dir(dir) {
		path := filepath.Join(dir, folderFile)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			f := &folder{path: path}
			if err := json.Unmarshal(b, f); err != nil {
				return nil, fmt.Errorf("%s can't be read: %w. Make it again with flawtrail use", path, err)
			}
			return f, nil
		}
		if filepath.Dir(dir) == dir {
			return nil, nil
		}
	}
}

// chosen is the name of the server to use, and what is known about it. The name is empty when
// it comes from the environment.
func (a *app) chosen() (string, server, error) {
	s, err := a.settings()
	if err != nil {
		return "", server{}, err
	}
	name := a.server
	address, token := a.env("FLAWTRAIL_URL"), a.env("FLAWTRAIL_TOKEN")
	if name == "" && token != "" && address == "" {
		return "", server{}, fail(exitUsage, "FLAWTRAIL_TOKEN is set and FLAWTRAIL_URL isn't: set both, so that the token goes nowhere else")
	}
	if name == "" && address != "" {
		origin, err := web.Origin(address)
		if err != nil {
			return "", server{}, fail(exitUsage, "FLAWTRAIL_URL: %v", err)
		}
		if token != "" {
			return "", server{Address: origin}, nil
		}
		for n, known := range s.Servers {
			if known.Address == origin && (name == "" || n == s.Default) {
				name = n
			}
		}
		if name == "" {
			return "", server{}, fail(exitSignIn, "you aren't signed in to %s. Run: flawtrail login %s. In CI, set FLAWTRAIL_TOKEN", origin, origin)
		}
	}
	from := ""
	if name == "" {
		name = a.env("FLAWTRAIL_SERVER")
	}
	if name == "" {
		f, err := a.folder()
		if err != nil {
			return "", server{}, err
		}
		if f != nil && f.Server != "" {
			name, from = f.Server, " This folder uses it: see "+f.path
		}
	}
	if name == "" {
		name = s.Default
	}
	if name == "" {
		return "", server{}, fail(exitSignIn, "you aren't signed in. Run: flawtrail login https://pentest.example.com, with the address of your Flawtrail")
	}
	name = strings.ToLower(name)
	known, ok := s.Servers[name]
	if !ok {
		names := make([]string, 0, len(s.Servers))
		for n := range s.Servers {
			names = append(names, n)
		}
		slices.Sort(names)
		have := "You have none yet"
		if len(names) > 0 {
			have = "You have " + strings.Join(names, ", ")
		}
		return "", server{}, fail(exitSignIn, "there is no server called %q here.%s %s. Run: flawtrail login --server %s https://pentest.example.com, with its address", name, from, have, name)
	}
	return name, known, nil
}

// connect gets ready to talk to the server, without doing so yet.
func (a *app) connect(options ...flawtrail.Option) (*session, error) {
	name, s, err := a.chosen()
	if err != nil {
		return nil, err
	}
	roots, err := a.authorities(s.CAFile)
	if err != nil {
		return nil, err
	}
	out := &session{name: name, address: s.Address, roots: roots}
	key := flawtrail.WithToken(a.env("FLAWTRAIL_TOKEN"))
	if name != "" {
		if out.store, err = a.store(name, s); err != nil {
			return nil, err
		}
		key = flawtrail.WithTokenSource(signin.NewSource(out.store, roots))
	}
	out.client, err = flawtrail.New(s.Address, append(append(options, a.options...), key, flawtrail.WithRootCAs(roots), flawtrail.WithUserAgent("flawtrail/"+flawtrail.Version))...)
	return out, err
}

// engagementRef is an engagement as somebody named it: by its id or its code.
type engagementRef struct {
	ref string
	// code is for people. It is empty when only the id is known.
	code string
	// id is whether ref is one for sure.
	id bool
}

var isID = regexp.MustCompile(`^c[a-z0-9]{24}$`)

// namedEngagement is which engagement a command is about, without asking the server.
func (a *app) namedEngagement() (engagementRef, error) {
	for _, ref := range []string{a.engagement, a.env("FLAWTRAIL_ENGAGEMENT")} {
		if ref = strings.TrimSpace(ref); ref != "" {
			if isID.MatchString(ref) {
				return engagementRef{ref: ref, id: true}, nil
			}
			return engagementRef{ref: ref, code: ref}, nil
		}
	}
	f, err := a.folder()
	if err != nil {
		return engagementRef{}, err
	}
	if f == nil || f.Engagement == "" {
		return engagementRef{}, fail(exitUsage, "which engagement? Run flawtrail use PT-26-014 once in this folder, or add --engagement PT-26-014. flawtrail engagements lists yours")
	}
	return engagementRef{ref: f.Engagement, code: f.Code, id: true}, nil
}

// find looks an engagement up by its code or id.
func (s *session) find(ctx context.Context, ref string) (*flawtrail.Engagement, error) {
	list, err := s.client.Engagements(ctx, flawtrail.EngagementQuery{IncludeClosed: true})
	if err != nil {
		return nil, err
	}
	var codes []string
	for i, e := range list {
		if e.ID == ref || strings.EqualFold(e.Code, ref) {
			return &list[i], nil
		}
		if e.AcceptsSubmissions {
			codes = append(codes, e.Code)
		}
	}
	have := "You reach none that is open"
	if len(codes) > 0 {
		have = "Open are " + strings.Join(codes[:min(len(codes), 10)], ", ")
	}
	return nil, fail(exitNotFound, "you reach no engagement called %q. %s. If you signed in, you chose there which ones this tool reaches", ref, have)
}

// engagementID is the id for a name.
func (s *session) engagementID(ctx context.Context, e engagementRef) (string, error) {
	if e.id {
		return e.ref, nil
	}
	found, err := s.find(ctx, e.ref)
	if err != nil {
		return "", err
	}
	return found.ID, nil
}

// work is the server and the engagement of a command.
func (a *app) work(ctx context.Context) (*session, string, error) {
	named, err := a.namedEngagement()
	if err != nil {
		return nil, "", err
	}
	s, err := a.connect()
	if err != nil {
		return nil, "", err
	}
	id, err := s.engagementID(ctx, named)
	return s, id, err
}

var findingRef = regexp.MustCompile(`(?i)^(?:(.+)-)?F-?0*(\d+)$`)

// findingID is the id for F-03, PT-26-014-F03 or an id.
func (a *app) findingID(ctx context.Context, s *session, ref string, engagement engagementRef) (string, error) {
	m := findingRef.FindStringSubmatch(ref)
	if m == nil {
		return ref, nil
	}
	if m[1] != "" {
		engagement = engagementRef{ref: m[1], code: m[1]}
	}
	if engagement.ref == "" {
		var err error
		if engagement, err = a.namedEngagement(); err != nil {
			return "", err
		}
	}
	id, err := s.engagementID(ctx, engagement)
	if err != nil {
		return "", err
	}
	list, err := s.client.Findings(ctx, id, flawtrail.FindingQuery{})
	if err != nil {
		return "", err
	}
	for _, f := range list {
		if own := findingRef.FindStringSubmatch(f.Ref); own != nil && own[2] == m[2] {
			return f.ID, nil
		}
	}
	return "", fail(exitNotFound, "there is no finding %s in that engagement. flawtrail findings lists them", ref)
}
