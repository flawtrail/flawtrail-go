package flawtrail

import (
	"context"
	"net/url"
	"time"
)

// Engagement is one test, as a list has it.
type Engagement struct {
	ID    string `json:"id"`
	Code  string `json:"code"`
	Title string `json:"title"`
	// Type is the kind of test, such as web_app or api.
	Type string `json:"type"`
	// Status is planned, active, reporting, delivered, closed or cancelled.
	Status    string     `json:"status"`
	StartDate *time.Time `json:"startDate"`
	EndDate   *time.Time `json:"endDate"`
	// MyRole is what you are on the team, or empty.
	MyRole  string      `json:"myRole"`
	Systems []SystemRef `json:"systems"`
	// AcceptsSubmissions is whether it takes findings, notes and log entries from you now.
	AcceptsSubmissions bool `json:"acceptsSubmissions"`
	// LockedAway is whether everything secret about it is encrypted. Only the list says so: the rest answers 423.
	LockedAway bool `json:"lockedAway"`
}

// SystemRef names a system.
type SystemRef struct {
	ID   string `json:"id,omitempty"`
	Key  string `json:"key"`
	Name string `json:"name"`
}

// EngagementQuery is which engagements to list.
type EngagementQuery struct {
	// IncludeClosed also lists those that were delivered or closed.
	IncludeClosed bool
}

func (q EngagementQuery) values() url.Values {
	v := url.Values{}
	if q.IncludeClosed {
		v.Set("includeClosed", "true")
	}
	return v
}

// Engagements lists the engagements you reach, the newest first.
func (c *Client) Engagements(ctx context.Context, q EngagementQuery) ([]Engagement, error) {
	return get[[]Engagement](ctx, c, "/api/v1/engagements", q.values())
}

// EngagementDetails is all of an engagement that you need before you test.
type EngagementDetails struct {
	ID         string `json:"id"`
	Code       string `json:"code"`
	Title      string `json:"title"`
	Type       string `json:"type"`
	Status     string `json:"status"`
	Summary    string `json:"summary"`
	TestPeriod struct {
		Start *time.Time `json:"start"`
		End   *time.Time `json:"end"`
	} `json:"testPeriod"`
	// Vendor is who tests, when that is another company.
	Vendor             string `json:"vendor"`
	MyRole             string `json:"myRole"`
	AcceptsSubmissions bool   `json:"acceptsSubmissions"`
	// Rules says what to keep to, in words.
	Rules string `json:"rules"`
	Scope struct {
		// In may be tested, Out never.
		In  []ScopeItem `json:"in"`
		Out []ScopeItem `json:"out"`
		// AlsoIn and AlsoOut are there when the scope is long. They count just as much, without
		// their kinds and notes. Note says so.
		AlsoIn  []string `json:"alsoIn,omitempty"`
		AlsoOut []string `json:"alsoOut,omitempty"`
		Note    string   `json:"note,omitempty"`
	} `json:"scope"`
	Systems []System `json:"systems"`
	Team    []struct {
		Name string `json:"name"`
		Role string `json:"role"`
		Kind string `json:"kind"`
	} `json:"team"`
	Templates []Template `json:"templates"`
	// OpenLeads is how many leads somebody still has to look at: see [Client.Leads].
	OpenLeads int `json:"openLeads"`
	// FindingFields are what this engagement also wants filled in, see [NewFinding.Fields].
	FindingFields []FindingField `json:"findingFields"`
	// Findings are those there already, so that you don't report what is known.
	Findings []KnownFinding `json:"findings"`
}

// ScopeItem is a target, or something that must not be tested.
type ScopeItem struct {
	// Kind is one of [ScopeKinds].
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Notes string `json:"notes"`
	// System is the key of the system it belongs to, or empty.
	System string `json:"system"`
}

// System is what is tested.
type System struct {
	ID          string `json:"id"`
	Key         string `json:"key"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	URL         string `json:"url"`
	Environment string `json:"environment"`
	Criticality string `json:"criticality"`
}

// Template is a finding that is written already, see [NewFinding.TemplateID].
type Template struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Category string   `json:"category"`
	Severity Severity `json:"severity"`
	CWE      string   `json:"cwe"`
}

// FindingField is an extra field of the findings in an engagement.
type FindingField struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	// Type is text, number, boolean, date or select.
	Type string `json:"type"`
	// Options are what a select can be.
	Options  []any  `json:"options,omitempty"`
	Required bool   `json:"required"`
	Help     string `json:"help"`
}

// KnownFinding is a finding as [EngagementDetails] names it.
type KnownFinding struct {
	ID          string       `json:"id"`
	Ref         string       `json:"ref"`
	Title       string       `json:"title"`
	Severity    Severity     `json:"severity"`
	State       FindingState `json:"state"`
	Source      string       `json:"source"`
	System      string       `json:"system"`
	Fingerprint string       `json:"fingerprint"`
	Affected    []string     `json:"affected"`
}

// Engagement reads one engagement: its scope, systems, test period, templates and findings.
func (c *Client) Engagement(ctx context.Context, id string) (*EngagementDetails, error) {
	return get[*EngagementDetails](ctx, c, at("/api/v1/engagements/%s", id), nil)
}

// NewEngagement is a test to plan. Whoever owns the agent or signed in leads it.
type NewEngagement struct {
	Title string `json:"title"`
	// Type is the kind of test: see [EngagementTypes].
	Type    string `json:"type"`
	Summary string `json:"summary,omitempty"`
	// StartDate and EndDate are days, such as 2027-02-01.
	StartDate string `json:"startDate,omitempty"`
	EndDate   string `json:"endDate,omitempty"`
	// Customer is the name or the key of who it is for, or "own". Needed when you test for customers.
	Customer string           `json:"customer,omitempty"`
	Scope    []NewScopeTarget `json:"scope,omitempty"`
}

// NewScopeTarget is a target of a [NewEngagement].
type NewScopeTarget struct {
	// Kind is one of [ScopeKinds].
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Notes string `json:"notes,omitempty"`
	// InScope is false for what must not be tested. Nil: true.
	InScope *bool `json:"inScope,omitempty"`
}

// EngagementTypes are the kinds of test.
var EngagementTypes = []string{"web_app", "api", "mobile_app", "external_network", "internal_network", "cloud", "ot", "code_review", "red_team", "bug_bounty", "retest"}

// ScopeKinds are the kinds of target.
var ScopeKinds = []string{"url", "domain", "host", "ip_range", "api", "mobile_app", "repository", "cloud_account", "other"}

// CreatedEngagement is an engagement that was made.
type CreatedEngagement struct {
	ID     string `json:"engagementId"`
	Code   string `json:"code"`
	Title  string `json:"title"`
	Status string `json:"status"`
	// Lead is the name of whoever leads it.
	Lead    string `json:"lead"`
	URL     string `json:"url"`
	Message string `json:"message"`
}

// CreateEngagement makes an engagement. It takes a key with the permission Create engagements.
func (c *Client) CreateEngagement(ctx context.Context, e NewEngagement) (*CreatedEngagement, error) {
	return post[*CreatedEngagement](ctx, c, "/api/v1/engagements", e, false)
}

// NewNote is something for the engagement's journal.
type NewNote struct {
	// Body is what you tested, found or ruled out, as plain text.
	Body string `json:"body"`
	// FindingID is the finding it is about, if any.
	FindingID string `json:"findingId,omitempty"`
}

// Note is what became of a [NewNote].
type Note struct {
	ID        string    `json:"noteId"`
	CreatedAt time.Time `json:"createdAt"`
}

// AddNote writes in the journal of an engagement.
func (c *Client) AddNote(ctx context.Context, engagementID string, n NewNote) (*Note, error) {
	return post[*Note](ctx, c, at("/api/v1/engagements/%s/notes", engagementID), n, false)
}
