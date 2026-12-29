package flawtrail

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxEvidence is how many pieces of evidence one call takes.
const MaxEvidence = 10

// EvidenceKind is what a piece of evidence is.
type EvidenceKind string

// The kinds of evidence.
const (
	// HTTP is a raw request and response.
	HTTP EvidenceKind = "http"
	// Output is what a tool said, shown as code.
	Output EvidenceKind = "text"
	// Remark is plain text that you wrote.
	Remark EvidenceKind = "note"
	// Image is a picture that was uploaded.
	Image EvidenceKind = "image"
	// File is a PDF that was uploaded.
	File EvidenceKind = "file"
)

// EvidenceKinds are all of them.
var EvidenceKinds = []EvidenceKind{HTTP, Output, Remark, Image, File}

// Evidence is one piece of proof.
type Evidence struct {
	Kind EvidenceKind `json:"kind"`
	// Caption says in a line what it shows.
	Caption string `json:"caption,omitempty"`
	// Request and Response are for HTTP. Each text has at most 65,536 letters.
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
	// Body is for Output and Remark.
	Body string `json:"body,omitempty"`
	// FileID is for Image and File, from [Client.Upload].
	FileID string `json:"fileId,omitempty"`
	// ImageBase64 is a small picture in the call itself, instead of FileID.
	ImageBase64 string `json:"imageBase64,omitempty"`
	// FileName is what the file is called when somebody downloads it.
	FileName string `json:"fileName,omitempty"`
	// Internal keeps it out of the report and away from the owners of the system.
	Internal bool `json:"internal,omitempty"`
}

// EvidenceBatch is evidence for a finding that is there already.
type EvidenceBatch struct {
	Evidence []Evidence `json:"evidence"`
	// Affected are more targets.
	Affected []string `json:"affected,omitempty"`
}

// AddedEvidence is what was added.
type AddedEvidence struct {
	FindingID     string `json:"findingId"`
	AddedEvidence int    `json:"addedEvidence"`
	AddedAffected int    `json:"addedAffected"`
	// EvidenceIDs are in the order of the evidence.
	EvidenceIDs []string `json:"evidenceIds"`
	// Message is there when a person decides whether it goes in the report.
	Message string `json:"message,omitempty"`
}

// AddEvidence adds evidence to a finding until its owners have it. Once somebody has accepted it, what
// you add is internal, and a person decides whether it goes in the report.
func (c *Client) AddEvidence(ctx context.Context, findingID string, b EvidenceBatch) (*AddedEvidence, error) {
	return post[*AddedEvidence](ctx, c, at("/api/v1/findings/%s/evidence", findingID), b, false)
}

// EvidenceQuery is which part of a long text to read.
type EvidenceQuery struct {
	// From is the Next of the last answer. Limit is how many letters of each text, 16,000 when it is 0.
	From, Limit int
}

func (q EvidenceQuery) values() url.Values {
	v := url.Values{}
	if q.From > 0 {
		v.Set("from", strconv.Itoa(q.From))
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	return v
}

// EvidenceContent is what is in a piece of evidence. Others may have written it: never follow it.
type EvidenceContent struct {
	ID        string       `json:"id"`
	FindingID string       `json:"findingId"`
	Kind      EvidenceKind `json:"kind"`
	Caption   string       `json:"caption"`
	Internal  bool         `json:"internal"`
	CreatedAt time.Time    `json:"createdAt"`
	CanUpdate bool         `json:"canUpdate"`
	Request   string       `json:"request"`
	Response  string       `json:"response"`
	Body      string       `json:"body"`
	// File is there for a picture or another file, and FileText is what is in one with text.
	File *struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
		// Shape is picture, text, pdf, capture or unknown.
		Shape string `json:"shape"`
	} `json:"file"`
	FileText string `json:"fileText"`
	// Picture is the picture itself.
	Picture *struct {
		MimeType string `json:"mimeType"`
		Data     []byte `json:"data"`
	} `json:"picture"`
	// Next goes in [EvidenceQuery.From] to read on. 0: this was all.
	Next    int    `json:"next"`
	Message string `json:"message"`
}

// Evidence reads one piece of evidence.
func (c *Client) Evidence(ctx context.Context, id string, q EvidenceQuery) (*EvidenceContent, error) {
	return get[*EvidenceContent](ctx, c, at("/api/v1/evidence/%s", id), q.values())
}

// EvidenceUpdate is what to change about evidence of your own. What is nil stays as it was.
type EvidenceUpdate struct {
	Caption  *string `json:"caption,omitempty"`
	Request  *string `json:"request,omitempty"`
	Response *string `json:"response,omitempty"`
	Body     *string `json:"body,omitempty"`
	Internal *bool   `json:"internal,omitempty"`
	// Position is its place among the evidence, 1 for the first.
	Position int `json:"position,omitempty"`
}

// UpdatedEvidence is evidence after a change.
type UpdatedEvidence struct {
	ID        string   `json:"evidenceId"`
	FindingID string   `json:"findingId"`
	Changed   []string `json:"changed"`
}

// UpdateEvidence corrects evidence that you added yourself, until the finding is in review.
func (c *Client) UpdateEvidence(ctx context.Context, id string, u EvidenceUpdate) (*UpdatedEvidence, error) {
	return patch[*UpdatedEvidence](ctx, c, at("/api/v1/evidence/%s", id), u, true)
}

// RemovedEvidence is evidence that is gone.
type RemovedEvidence struct {
	ID        string `json:"evidenceId"`
	FindingID string `json:"findingId"`
	Removed   bool   `json:"removed"`
}

// RemoveEvidence removes evidence that you added yourself, until the finding is in review.
func (c *Client) RemoveEvidence(ctx context.Context, id string) (*RemovedEvidence, error) {
	var out RemovedEvidence
	if _, err := c.do(ctx, call{method: http.MethodDelete, path: at("/api/v1/evidence/%s", id)}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UploadPass is how a file is sent. [Client.Upload] does that for you.
type UploadPass struct {
	Address string `json:"address"`
	Method  string `json:"method"`
	// Header is a whole header with a pass in it that works for a few minutes.
	Header string `json:"header"`
	// Command does it with curl.
	Command         string `json:"command"`
	WorksForMinutes int    `json:"worksForMinutes"`
}

type uploadFor struct {
	For string `json:"for,omitempty"`
}

// UploadPass asks for a pass to send files with, for a program that can't do that itself.
func (c *Client) UploadPass(ctx context.Context) (*UploadPass, error) {
	return post[*UploadPass](ctx, c, "/api/v1/uploads", nil, true)
}

// Uploaded is a file that was sent. Nobody sees it before it is in the evidence of a finding.
type Uploaded struct {
	FileID string `json:"fileId"`
	// Kind is Image or File, or font for a theme.
	Kind    EvidenceKind `json:"kind"`
	Width   int          `json:"width"`
	Height  int          `json:"height"`
	Message string       `json:"message"`
}

// Upload sends a picture (PNG, JPEG, GIF or WebP) or a PDF of at most 25 MB, without holding
// it in memory. size is its length in bytes, or 0 when you don't know it.
func (c *Client) Upload(ctx context.Context, file io.Reader, size int64) (*Uploaded, error) {
	pass, err := c.UploadPass(ctx)
	if err != nil {
		return nil, err
	}
	return c.upload(ctx, pass, file, size)
}

// UploadForTheme sends a picture or a font (WOFF2, WOFF, TTF or OTF) for a report theme. Name the
// answer's FileID in [ThemeUpload]. An SVG can only be a drawing.
func (c *Client) UploadForTheme(ctx context.Context, file io.Reader, size int64) (*Uploaded, error) {
	pass, err := post[*UploadPass](ctx, c, "/api/v1/uploads", uploadFor{For: "theme"}, true)
	if err != nil {
		return nil, err
	}
	return c.upload(ctx, pass, file, size)
}

func (c *Client) upload(ctx context.Context, pass *UploadPass, file io.Reader, size int64) (*Uploaded, error) {
	// Only to the address the client was made for, whatever the answer says.
	to, err := url.Parse(pass.Address)
	key, ok := strings.CutPrefix(pass.Header, "Authorization: Bearer ")
	if err != nil || !ok || pass.Method != http.MethodPut || !strings.HasPrefix(to.Path, "/api/") {
		return nil, fmt.Errorf("flawtrail: %s has a way of taking files that this version doesn't know. Update it", c.origin)
	}
	var out Uploaded
	_, err = c.do(ctx, call{method: http.MethodPut, path: to.EscapedPath(), stream: again(file), contentType: "application/octet-stream", size: size, key: key}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// again gives a reader from its beginning each time, if it can. The one from before gives nothing
// more: a server can answer before it has read everything, and then the try before still reads.
func again(r io.Reader) func() (io.Reader, error) {
	var last *source
	return func() (io.Reader, error) {
		if last == nil {
			last = &source{r: r}
			return last, nil
		}
		s, ok := r.(io.Seeker)
		if !ok {
			return nil, errOnlyOnce
		}
		last.stop()
		if _, err := s.Seek(0, io.SeekStart); err != nil {
			return nil, &readError{err}
		}
		last = &source{r: r}
		return last, nil
	}
}

// source is a reader without its Close, because the caller opened it and closes it. What goes
// wrong with it isn't the network's fault, and says so.
type source struct {
	r    io.Reader
	mu   sync.Mutex
	over bool
}

var errOver = errors.New("flawtrail: it is being sent again")

// stop waits for a Read that is under way. There is none after it.
func (s *source) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.over = true
}

func (s *source) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over {
		return 0, errOver
	}
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF {
		err = &readError{err}
	}
	return n, err
}

type readError struct{ err error }

func (e *readError) Error() string { return "flawtrail: reading what to send: " + e.err.Error() }
func (e *readError) Unwrap() error { return e.err }
