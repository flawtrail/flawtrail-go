package flawtrail

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// ScanTool is a scanner whose exports Flawtrail reads.
type ScanTool string

// The scanners.
const (
	Burp   ScanTool = "burp"
	Nessus ScanTool = "nessus"
	Nuclei ScanTool = "nuclei"
	ZAP    ScanTool = "zap"
	SARIF  ScanTool = "sarif"
)

// ScanTools are all of them.
var ScanTools = []ScanTool{Burp, Nessus, Nuclei, ZAP, SARIF}

// Scan is a scanner's export.
type Scan struct {
	// FileName is what the file is called, such as scan.jsonl.
	FileName string `json:"fileName"`
	// Content is the export as UTF-8 text, at most 25 MB. It is sent as it is read.
	Content io.Reader `json:"content"`
	// Tool is which scanner made it. Empty: found out from the content.
	Tool ScanTool `json:"tool,omitempty"`
	// IncludeInformational also takes what Nessus only informs about.
	IncludeInformational bool `json:"includeInformational,omitempty"`
}

// Imported is what became of a [Scan]. All of it waits in triage.
type Imported struct {
	BatchID string   `json:"batchId"`
	Tool    ScanTool `json:"tool"`
	// Created are new, Updated and Unchanged were there already, Skipped were left out.
	Created   int      `json:"created"`
	Updated   int      `json:"updated"`
	Unchanged int      `json:"unchanged"`
	Skipped   int      `json:"skipped"`
	Warnings  []string `json:"warnings"`
}

// ImportScan hands in a scanner's export. Each issue waits in triage, and one that is there
// already isn't made again. At most 20 in ten minutes.
func (c *Client) ImportScan(ctx context.Context, engagementID string, s Scan) (*Imported, error) {
	if s.Content == nil {
		return nil, fmt.Errorf("flawtrail: the scan %q has no content", s.FileName)
	}
	content := again(s.Content)
	stream := func() (io.Reader, error) {
		from, err := content()
		if err != nil {
			return nil, err
		}
		about, err := json.Marshal(struct {
			FileName             string   `json:"fileName"`
			Tool                 ScanTool `json:"tool,omitempty"`
			IncludeInformational bool     `json:"includeInformational,omitempty"`
		}{s.FileName, s.Tool, s.IncludeInformational})
		if err != nil {
			return nil, err
		}
		r, w := io.Pipe()
		go func() {
			_, _ = w.Write(append(about[:len(about)-1], `,"content":"`...))
			err := writeJSONText(w, from)
			if err == nil {
				_, err = w.Write([]byte(`"}`))
			}
			_ = w.CloseWithError(err)
		}()
		return r, nil
	}
	var out Imported
	_, err := c.do(ctx, call{method: http.MethodPost, path: at("/api/v1/engagements/%s/imports", engagementID), stream: stream, contentType: "application/json"}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// writeJSONText writes a text as the inside of a JSON string, piece by piece.
func writeJSONText(w io.Writer, from io.Reader) error {
	in, out := bufio.NewReaderSize(from, 64<<10), bufio.NewWriterSize(w, 64<<10)
	for {
		r, size, err := in.ReadRune()
		if err == io.EOF {
			return out.Flush()
		}
		if err != nil {
			return err
		}
		switch {
		case r == '"' || r == '\\':
			_ = out.WriteByte('\\')
			_ = out.WriteByte(byte(r))
		case r == '\n':
			_, _ = out.WriteString(`\n`)
		case r == '\r':
			_, _ = out.WriteString(`\r`)
		case r == '\t':
			_, _ = out.WriteString(`\t`)
		case r < 0x20:
			_, _ = fmt.Fprintf(out, `\u%04x`, r)
		case r == 0xfffd && size == 1:
			_, _ = out.WriteString("\ufffd")
		default:
			// The writer keeps its first error, and Flush returns it.
			_, _ = out.WriteRune(r)
		}
	}
}
