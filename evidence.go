package flawtrail

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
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
}

// AddEvidence adds evidence to a finding: to one in triage, or with Write in my name to
// every finding that person may edit.
func (c *Client) AddEvidence(ctx context.Context, findingID string, b EvidenceBatch) (*AddedEvidence, error) {
	return post[*AddedEvidence](ctx, c, at("/api/v1/findings/%s/evidence", findingID), b, false)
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

// UploadPass asks for a pass to send files with, for a program that can't do that itself.
func (c *Client) UploadPass(ctx context.Context) (*UploadPass, error) {
	return post[*UploadPass](ctx, c, "/api/v1/uploads", nil, true)
}

// Uploaded is a file that was sent. Nobody sees it before it is in the evidence of a finding.
type Uploaded struct {
	FileID string `json:"fileId"`
	// Kind is Image or File.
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

// again gives a reader from its beginning each time, if it can.
func again(r io.Reader) func() (io.Reader, error) {
	first := true
	return func() (io.Reader, error) {
		if first {
			first = false
			return source{r}, nil
		}
		s, ok := r.(io.Seeker)
		if !ok {
			return nil, errOnlyOnce
		}
		if _, err := s.Seek(0, io.SeekStart); err != nil {
			return nil, &readError{err}
		}
		return source{r}, nil
	}
}

// source is a reader without its Close, because the caller opened it and closes it. What goes
// wrong with it isn't the network's fault, and says so.
type source struct{ r io.Reader }

func (s source) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF {
		err = &readError{err}
	}
	return n, err
}

type readError struct{ err error }

func (e *readError) Error() string { return "flawtrail: reading what to send: " + e.err.Error() }
func (e *readError) Unwrap() error { return e.err }
