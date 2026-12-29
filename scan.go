package flawtrail

import (
	"bytes"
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
	// Content is the export as UTF-8 text, at most 25 MB.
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
	content, err := whole(s.Content, 0)
	if err != nil {
		return nil, err
	}
	var body bytes.Buffer
	e := json.NewEncoder(&body)
	// Scans are full of < and >. As \u003c they are six times as long.
	e.SetEscapeHTML(false)
	if err := e.Encode(struct {
		FileName             string   `json:"fileName"`
		Content              string   `json:"content"`
		Tool                 ScanTool `json:"tool,omitempty"`
		IncludeInformational bool     `json:"includeInformational,omitempty"`
	}{s.FileName, string(content), s.Tool, s.IncludeInformational}); err != nil {
		return nil, fmt.Errorf("flawtrail: %w", err)
	}
	var out Imported
	_, err = c.do(ctx, call{method: http.MethodPost, path: at("/api/v1/engagements/%s/imports", engagementID), raw: body.Bytes()}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
