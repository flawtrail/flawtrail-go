package flawtrail

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// What an entry in the activity log holds, counted as JavaScript counts letters (UTF-16).
const (
	MaxLogTool        = 100
	MaxLogCommand     = 4000
	MaxLogSource      = 200
	MaxLogTarget      = 500
	MaxLogAccount     = 200
	MaxLogDescription = 2000
	MaxLogOutput      = 10_000
	MaxLogOutcome     = 200
	// MaxLogEntries is how many one call takes, and a page has.
	MaxLogEntries = 200
)

// LogEntry is what somebody did, from where, against what and when.
type LogEntry struct {
	ID        string    `json:"id"`
	StartedAt time.Time `json:"startedAt"`
	// EndedAt is nil when nobody wrote down an end: it may still be running.
	EndedAt *time.Time `json:"endedAt"`
	// Who is the name of whoever did it. Kind is human or agent, App what a person logged it with.
	Who     string `json:"who"`
	Kind    string `json:"kind"`
	App     string `json:"app"`
	Tool    string `json:"tool"`
	Command string `json:"command"`
	// Source is the address it came from, as the target sees it.
	Source      string      `json:"source"`
	Target      string      `json:"target"`
	Account     string      `json:"account"`
	Description string      `json:"description"`
	Output      string      `json:"output"`
	Outcome     string      `json:"outcome"`
	Tags        []string    `json:"tags"`
	Finding     *LogFinding `json:"finding"`
	// Own is whether you can finish it.
	Own bool `json:"own"`
}

// LogFinding is the finding an entry led to.
type LogFinding struct {
	ID    string `json:"id"`
	Ref   string `json:"ref"`
	Title string `json:"title"`
}

// LogQuery is which entries to read.
type LogQuery struct {
	// From and To leave what was going on between them. Zero: from the beginning, until now.
	From, To time.Time
	// Search is a text that an entry has in it.
	Search string
	// After is the Next of the page before.
	After string
	// Limit is how many entries a page has, at most [MaxLogEntries]. 0: 50.
	Limit int
}

func (q LogQuery) values() url.Values {
	v := url.Values{}
	if !q.From.IsZero() {
		v.Set("from", q.From.UTC().Format(time.RFC3339Nano))
	}
	if !q.To.IsZero() {
		v.Set("to", q.To.UTC().Format(time.RFC3339Nano))
	}
	if q.Search != "" {
		v.Set("q", q.Search)
	}
	if q.After != "" {
		v.Set("after", q.After)
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	return v
}

// LogPage is a page of the activity log.
type LogPage struct {
	Entries []LogEntry `json:"entries"`
	// Next goes in [LogQuery.After] for the page after this one. Empty on the last.
	Next string `json:"next"`
}

// LogPage reads one page of the activity log, the newest first.
func (c *Client) LogPage(ctx context.Context, engagementID string, q LogQuery) (*LogPage, error) {
	return get[*LogPage](ctx, c, at("/api/v1/engagements/%s/log", engagementID), q.values())
}

// Log reads the activity log, the newest first, one page after the other for as long as you go on.
//
//	for entry, err := range client.Log(ctx, id, flawtrail.LogQuery{Search: "nmap"}) {
//		if err != nil {
//			return err
//		}
//		fmt.Println(entry.StartedAt, entry.Command)
//	}
func (c *Client) Log(ctx context.Context, engagementID string, q LogQuery) iter.Seq2[LogEntry, error] {
	return func(yield func(LogEntry, error) bool) {
		for {
			page, err := c.LogPage(ctx, engagementID, q)
			if err != nil {
				yield(LogEntry{}, err)
				return
			}
			for _, e := range page.Entries {
				if !yield(e, nil) {
					return
				}
			}
			if page.Next == "" || page.Next == q.After {
				return
			}
			q.After = page.Next
		}
	}
}

// NewLogEntry is something to write in the activity log. Leave passwords and tokens out of
// it: the package secrets finds them.
type NewLogEntry struct {
	// Key is a name of your own. Sending an entry with the same key again adds nothing.
	Key       string    `json:"key,omitempty"`
	StartedAt time.Time `json:"startedAt"`
	// EndedAt stays nil for what took no time, or still runs. [Client.FinishLog] adds it later.
	EndedAt     *time.Time `json:"endedAt,omitempty"`
	Tool        string     `json:"tool"`
	Command     string     `json:"command,omitempty"`
	Source      string     `json:"source,omitempty"`
	Target      string     `json:"target,omitempty"`
	Account     string     `json:"account,omitempty"`
	Description string     `json:"description,omitempty"`
	Output      string     `json:"output,omitempty"`
	Outcome     string     `json:"outcome,omitempty"`
	Tags        []string   `json:"tags,omitempty"`
	FindingID   string     `json:"findingId,omitempty"`
}

type newLogEntries struct {
	Entries []NewLogEntry `json:"entries"`
}

// Logged is what became of entries.
type Logged struct {
	// Added is how many are new. Known is how many were there already, by their key.
	Added int `json:"added"`
	Known int `json:"known"`
	// IDs are in the order of the entries.
	IDs []string `json:"ids"`
	// Warnings say which entries look like they hold a password or a token.
	Warnings []string `json:"warnings,omitempty"`
}

// AddLog writes at most [MaxLogEntries] entries in the activity log. An entry without a key
// gets one, so that trying again after a lost answer adds nothing twice.
func (c *Client) AddLog(ctx context.Context, engagementID string, entries ...NewLogEntry) (*Logged, error) {
	if len(entries) == 0 {
		return &Logged{}, nil
	}
	if len(entries) > MaxLogEntries {
		return nil, fmt.Errorf("flawtrail: %d entries are too many for one call: send at most %d", len(entries), MaxLogEntries)
	}
	keyed := make([]NewLogEntry, len(entries))
	for i, e := range entries {
		if e.Key == "" {
			e.Key = rand.Text()
		}
		keyed[i] = e
	}
	return post[*Logged](ctx, c, at("/api/v1/engagements/%s/log", engagementID), newLogEntries{keyed}, true)
}

// LogEnd finishes an entry. What is empty stays as it was.
type LogEnd struct {
	EndedAt     *time.Time `json:"endedAt,omitempty"`
	Outcome     string     `json:"outcome,omitempty"`
	Output      string     `json:"output,omitempty"`
	Description string     `json:"description,omitempty"`
	// FindingID is the finding it led to, in the same engagement.
	FindingID string `json:"findingId,omitempty"`
	// NoEnd takes the end away, for what is still going on after all.
	NoEnd bool `json:"-"`
	// NoFinding takes the link to a finding away.
	NoFinding bool `json:"-"`
}

// MarshalJSON writes null for what is taken away.
func (e LogEnd) MarshalJSON() ([]byte, error) {
	type plain LogEnd
	out := struct {
		plain
		EndedAt   any `json:"endedAt,omitempty"`
		FindingID any `json:"findingId,omitempty"`
	}{plain: plain(e)}
	nothing := json.RawMessage("null")
	if e.EndedAt != nil {
		out.EndedAt = e.EndedAt
	} else if e.NoEnd {
		out.EndedAt = nothing
	}
	if e.FindingID != "" {
		out.FindingID = e.FindingID
	} else if e.NoFinding {
		out.FindingID = nothing
	}
	return json.Marshal(out)
}

// Finished is an entry that was finished.
type Finished struct {
	ID       string   `json:"id"`
	Warnings []string `json:"warnings,omitempty"`
}

// FinishLog says when something ended, what came of it and which finding it led to. Only for
// your own entries.
func (c *Client) FinishLog(ctx context.Context, engagementID, entryID string, e LogEnd) (*Finished, error) {
	var out Finished
	_, err := c.do(ctx, call{method: http.MethodPatch, path: at("/api/v1/engagements/%s/log/%s", engagementID, entryID), body: e, again: true}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
