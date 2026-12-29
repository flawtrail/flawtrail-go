package cli

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/lockfile"
	"github.com/flawtrail/flawtrail-go/internal/web"
	"github.com/flawtrail/flawtrail-go/signin"
	"github.com/flawtrail/flawtrail-go/signin/keystore"
)

// Entries for the activity log that couldn't be sent wait in files, one each. They say who was
// attacked and how, so they are encrypted with a key in the password store. Without one that
// works they are plain, in a folder that only the person can read, and the tool says so.

// kept is an entry that waits.
type kept struct {
	// Address is the server it is for. It never goes to another.
	Address string `json:"address"`
	// Engagement is the engagement as it was named. ByID is whether that is its id.
	Engagement string `json:"engagement"`
	ByID       bool   `json:"byId,omitempty"`
	Code       string `json:"code,omitempty"`
	// Finding is what was said with --finding, when that couldn't be looked up either.
	Finding string                `json:"finding,omitempty"`
	Entry   flawtrail.NewLogEntry `json:"entry"`

	path string
}

func (k *kept) ref() engagementRef {
	return engagementRef{ref: k.Engagement, code: k.Code, id: k.ByID}
}

// sealed is what a file has in it.
type sealed struct {
	// Address stands outside too, so that counting needs no key.
	Address string `json:"address"`
	Nonce   []byte `json:"nonce,omitempty"`
	Sealed  []byte `json:"sealed,omitempty"`
	Plain   *kept  `json:"plain,omitempty"`
}

const keptKey = "key for kept entries"

// keptCipher is made once, by the first process that keeps something.
func (a *app) keptCipher(ctx context.Context, p paths, create bool) (cipher.AEAD, error) {
	unlock, err := lockfile.Lock(ctx, p.lock("kept-key"))
	if err != nil {
		return nil, err
	}
	defer unlock()
	text, err := keystore.Get(service, p.entry(keptKey))
	if errors.Is(err, signin.ErrNoKeys) && create {
		key := make([]byte, 32)
		_, _ = rand.Read(key)
		text = base64.StdEncoding.EncodeToString(key)
		err = keystore.Set(service, p.entry(keptKey), text)
	}
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, errors.New("the key for kept entries in the password store can't be read")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// keep writes an entry down for later. It says whether it is encrypted.
func (a *app) keep(ctx context.Context, k *kept) (bool, error) {
	p, err := a.where()
	if err != nil {
		return false, err
	}
	out := sealed{Address: k.Address}
	box, err := a.keptCipher(ctx, p, true)
	if err == nil {
		b, err := json.Marshal(k)
		if err != nil {
			return false, err
		}
		out.Nonce = make([]byte, box.NonceSize())
		_, _ = rand.Read(out.Nonce)
		out.Sealed = box.Seal(nil, out.Nonce, b, []byte(k.Address))
	} else {
		out.Plain = k
	}
	b, err := json.Marshal(out)
	if err != nil {
		return false, err
	}
	name := fmt.Sprintf("%d-%s.json", k.Entry.StartedAt.UnixMilli(), rand.Text()[:8])
	return out.Plain == nil, keystore.WriteFile(filepath.Join(p.kept(), name), b)
}

// readKept reads what waits for a server, the oldest first. What can't be read is an error, not a loss.
func (a *app) readKept(ctx context.Context, address string, open bool) ([]*kept, error) {
	p, err := a.where()
	if err != nil {
		return nil, err
	}
	files, err := os.ReadDir(p.kept())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var out []*kept
	var box cipher.AEAD
	var broken error
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		path := filepath.Join(p.kept(), f.Name())
		b, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			// Another process has just sent it.
			continue
		}
		var s sealed
		if err == nil {
			err = json.Unmarshal(b, &s)
		}
		if err != nil {
			broken = fmt.Errorf("%s can't be read: %w", path, err)
			continue
		}
		if s.Address != address {
			continue
		}
		k := s.Plain
		if k == nil {
			k = &kept{Address: s.Address}
			if open {
				if box == nil {
					if box, err = a.keptCipher(ctx, p, false); err != nil {
						return out, fail(exitWrong, "the entries that wait are encrypted, and their key can't be had from the password store of this computer. flawtrail sync --discard throws them away")
					}
				}
				text, err := box.Open(nil, s.Nonce, s.Sealed, []byte(s.Address))
				if err == nil {
					err = json.Unmarshal(text, k)
				}
				if err != nil {
					broken = fmt.Errorf("%s can't be opened with the key in the password store", path)
					continue
				}
			}
		}
		k.path = path
		out = append(out, k)
	}
	return out, broken
}

// keptFor is how many entries wait for a server.
func (a *app) keptFor(address string) int {
	list, _ := a.readKept(context.Background(), address, false)
	return len(list)
}

// send writes an entry in the log, whether or not the server has its beginning already.
func (a *app) send(ctx context.Context, s *session, k *kept) (*flawtrail.Logged, error) {
	engagement, err := s.engagementID(ctx, k.ref())
	if err != nil {
		return nil, err
	}
	if k.Finding != "" {
		if k.Entry.FindingID, err = a.findingID(ctx, s, k.Finding, engagementRef{ref: engagement, id: true}); err != nil {
			return nil, err
		}
	}
	done, err := s.client.AddLog(ctx, engagement, k.Entry)
	if err != nil {
		return nil, err
	}
	if done.Known > 0 && k.Entry.EndedAt != nil {
		end, err := s.client.FinishLog(ctx, engagement, done.IDs[0], endOfEntry(k.Entry))
		if err != nil {
			return nil, err
		}
		done.Warnings = append(done.Warnings, end.Warnings...)
	}
	return done, nil
}

func endOfEntry(e flawtrail.NewLogEntry) flawtrail.LogEnd {
	return flawtrail.LogEnd{EndedAt: e.EndedAt, Outcome: e.Outcome, Output: e.Output}
}

// later is whether an entry can go through another time, as it is.
func later(err error) bool {
	var lost *flawtrail.Unreachable
	status := 0
	if no := saidNo(err); no != nil {
		status = no.Status
	}
	return errors.As(err, &lost) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, signin.ErrEnded) || errors.Is(err, signin.ErrNoKeys) ||
		status == http.StatusUnauthorized || status == http.StatusTooManyRequests || status >= 500
}

type synced struct {
	Sent    int `json:"sent"`
	Waiting int `json:"waiting"`
	// Refused says why entries didn't go through that won't another time either.
	Refused []string `json:"refused"`
}

// sync sends what waits for a server. It stops at the first that shows the server isn't there.
func (a *app) sync(ctx context.Context, s *session) (synced, error) {
	out := synced{Refused: []string{}}
	p, err := a.where()
	if err != nil {
		return out, err
	}
	if a.keptFor(s.address) == 0 {
		return out, nil
	}
	// One process at a time. Twice does no harm, because each entry has a key.
	unlock, err := lockfile.Lock(ctx, p.lock("kept"))
	if err != nil {
		return out, err
	}
	defer unlock()
	list, broken := a.readKept(ctx, s.address, true)
	out.Waiting = len(list)
	for _, k := range list {
		if _, err := a.send(ctx, s, k); err != nil {
			if later(err) {
				return out, err
			}
			_, why := explain(err)
			out.Refused = append(out.Refused, fmt.Sprintf("%s, %s: %s", moment(k.Entry.StartedAt), k.Entry.Tool, why))
			continue
		}
		if err := os.Remove(k.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return out, err
		}
		out.Sent++
		out.Waiting--
	}
	return out, broken
}

func (a *app) syncCommand() *cobra.Command {
	var dryRun, discard bool
	c := &cobra.Command{
		Use:   "sync",
		Short: "Send the entries that couldn't be sent before",
		Long: `Send the entries for the activity log that couldn't be sent before, such as from a place
without a network. That also happens automatically, after the next entry that goes through.`,
		Example: `  flawtrail sync
  flawtrail sync --dry-run
  flawtrail sync --discard`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := a.connect()
			if err != nil {
				return err
			}
			if discard {
				list, err := a.readKept(cmd.Context(), s.address, false)
				if err != nil {
					return err
				}
				for _, k := range list {
					if err := os.Remove(k.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
						return err
					}
				}
				return a.print(map[string]int{"discarded": len(list)}, func(w io.Writer) {
					fmt.Fprintf(w, "%s thrown away.\n", capital(count(len(list), "entry", "entries")))
				})
			}
			if dryRun {
				list, err := a.readKept(cmd.Context(), s.address, true)
				if err != nil {
					return err
				}
				if list == nil {
					list = []*kept{}
				}
				return a.print(list, func(w io.Writer) {
					if len(list) == 0 {
						fmt.Fprintln(w, "Nothing waits.")
						return
					}
					t := &table{heads: []string{"When", "Engagement", "Tool", "Target", "Command"}, wide: 4}
					for _, k := range list {
						t.add(moment(k.Entry.StartedAt), first(k.Code, k.Engagement), k.Entry.Tool, k.Entry.Target, first(k.Entry.Command, k.Entry.Description))
					}
					a.table(w, t)
				})
			}
			done, err := a.sync(cmd.Context(), s)
			if err != nil && done.Sent == 0 {
				return err
			}
			if printErr := a.print(done, func(w io.Writer) {
				if done.Sent == 0 && len(done.Refused) == 0 {
					fmt.Fprintln(w, "Nothing waits.")
					return
				}
				fmt.Fprintf(w, "%s sent.\n", capital(count(done.Sent, "entry", "entries")))
				for _, why := range done.Refused {
					fmt.Fprintf(w, "Not sent: %s\n", web.Plain(why))
				}
			}); printErr != nil {
				return printErr
			}
			if err == nil && len(done.Refused) > 0 {
				return silent(exitWrong)
			}
			return err
		},
	}
	c.Flags().BoolVar(&dryRun, "dry-run", false, "show what waits, and send nothing")
	c.Flags().BoolVar(&discard, "discard", false, "throw away what waits for this server")
	c.MarkFlagsMutuallyExclusive("dry-run", "discard")
	return c
}

func first(texts ...string) string {
	for _, t := range texts {
		if t != "" {
			return t
		}
	}
	return ""
}

// soon is how long sending may keep somebody waiting who only wants to go on.
const soon = 10 * time.Second
