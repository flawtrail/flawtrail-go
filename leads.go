package flawtrail

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Lead is something that is worth a look and isn't a finding yet. The whole team works from
// them, and they are never in the report.
type Lead struct {
	ID   string `json:"id"`
	Text string `json:"text"`
	Done bool   `json:"done"`
	// Outcome is what came of it, or empty.
	Outcome string `json:"outcome"`
	// Finding is what it became, if anything.
	Finding   *FindingRef `json:"finding"`
	By        *Person     `json:"by"`
	CreatedAt time.Time   `json:"createdAt"`
	DoneAt    *time.Time  `json:"doneAt"`
}

// FindingRef names a finding.
type FindingRef struct {
	ID string `json:"id"`
	// Ref is F-02, or empty while it waits in triage.
	Ref   string `json:"ref"`
	Title string `json:"title"`
}

// LeadQuery is which leads to list.
type LeadQuery struct {
	// Done lists those that somebody is done with, instead of those that are open.
	Done bool
}

func (q LeadQuery) values() url.Values {
	v := url.Values{}
	if q.Done {
		v.Set("done", "true")
	}
	return v
}

// Leads lists the leads of an engagement, the newest first.
func (c *Client) Leads(ctx context.Context, engagementID string, q LeadQuery) ([]Lead, error) {
	return get[[]Lead](ctx, c, at("/api/v1/engagements/%s/leads", engagementID), q.values())
}

type newLead struct {
	Text string `json:"text"`
}

// AddedLead is a lead that was added.
type AddedLead struct {
	ID        string    `json:"leadId"`
	CreatedAt time.Time `json:"createdAt"`
}

// AddLead adds a lead: what is worth a look and why, with the address, as plain text.
func (c *Client) AddLead(ctx context.Context, engagementID, text string) (*AddedLead, error) {
	return post[*AddedLead](ctx, c, at("/api/v1/engagements/%s/leads", engagementID), newLead{text}, false)
}

// LeadChange says what came of a lead. What is nil or empty stays as it was.
type LeadChange struct {
	// Done is true when somebody looked at it, false to open it again.
	Done    *bool  `json:"done,omitempty"`
	Outcome string `json:"outcome,omitempty"`
	// FindingID is the finding it became. The lead is done then.
	FindingID string `json:"findingId,omitempty"`
}

// ChangedLead is a lead after a change.
type ChangedLead struct {
	ID        string `json:"leadId"`
	Done      bool   `json:"done"`
	Outcome   string `json:"outcome"`
	FindingID string `json:"findingId"`
}

// UpdateLead says what came of a lead, or opens it again.
func (c *Client) UpdateLead(ctx context.Context, leadID string, l LeadChange) (*ChangedLead, error) {
	return patch[*ChangedLead](ctx, c, at("/api/v1/leads/%s", leadID), l, true)
}

func patch[T any](ctx context.Context, c *Client, path string, body any, again bool) (T, error) {
	var out T
	_, err := c.do(ctx, call{method: http.MethodPatch, path: path, body: body, again: again}, &out)
	return out, err
}
