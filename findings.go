package flawtrail

import (
	"context"
	"net/url"
	"time"
)

// Severity is how bad a finding is.
type Severity string

// The severities, the worst first.
const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

// Severities are all of them, the worst first.
var Severities = []Severity{Critical, High, Medium, Low, Info}

// FindingState is where a finding is in the review.
type FindingState string

// The states of a finding.
const (
	Triage           FindingState = "triage"
	Draft            FindingState = "draft"
	InReview         FindingState = "in_review"
	ChangesRequested FindingState = "changes_requested"
	Ready            FindingState = "ready"
	Dismissed        FindingState = "dismissed"
)

// FindingStates are all of them.
var FindingStates = []FindingState{Triage, Draft, InReview, ChangesRequested, Ready, Dismissed}

// Person is somebody, or an agent.
type Person struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
	// Kind is human or agent.
	Kind string `json:"kind,omitempty"`
}

// FindingSummary is a finding as a list has it.
type FindingSummary struct {
	ID     string `json:"id"`
	Number int    `json:"number"`
	// Ref is F-02, or empty while it waits in triage. FullRef has the engagement's code too.
	Ref       string       `json:"ref"`
	FullRef   string       `json:"fullRef"`
	Title     string       `json:"title"`
	Severity  Severity     `json:"severity"`
	CVSSScore *float64     `json:"cvssScore"`
	State     FindingState `json:"state"`
	// Status is how its owners are doing with it, after it was released.
	Status string `json:"status"`
	// Source is manual, agent or import. SourceDetail says which tool.
	Source        string       `json:"source"`
	SourceDetail  string       `json:"sourceDetail"`
	ReleasedAt    *time.Time   `json:"releasedAt"`
	DueAt         *time.Time   `json:"dueAt"`
	Overdue       bool         `json:"overdue"`
	RiskUntil     *time.Time   `json:"riskUntil"`
	Ticket        string       `json:"ticket"`
	UpdatedAt     *time.Time   `json:"updatedAt"`
	CreatedAt     *time.Time   `json:"createdAt"`
	DuplicateOfID string       `json:"duplicateOfId"`
	Engagement    *Engagement  `json:"engagement"`
	System        *SystemRef   `json:"system"`
	Assignee      *Person      `json:"assignee"`
	Fixers        []any        `json:"fixers"`
	CreatedBy     *Person      `json:"createdBy"`
	EvidenceCount int          `json:"evidenceCount"`
	AffectedCount int          `json:"affectedCount"`
	RetestRequest *RetestAsked `json:"retestRequest"`
}

// RetestAsked is a retest that the owners of a finding asked for.
type RetestAsked struct {
	Note        string     `json:"note"`
	RequestedAt *time.Time `json:"requestedAt"`
	RequestedBy *Person    `json:"requestedBy"`
}

// FindingQuery is which findings to list.
type FindingQuery struct {
	// State is only those in this state. Empty: all.
	State FindingState
}

func (q FindingQuery) values() url.Values {
	v := url.Values{}
	if q.State != "" {
		v.Set("state", string(q.State))
	}
	return v
}

// Findings lists the findings of an engagement.
func (c *Client) Findings(ctx context.Context, engagementID string, q FindingQuery) ([]FindingSummary, error) {
	return get[[]FindingSummary](ctx, c, at("/api/v1/engagements/%s/findings", engagementID), q.values())
}

// CVSS is how a finding was scored.
type CVSS struct {
	Vector  string  `json:"vector"`
	Score   float64 `json:"score"`
	Version string  `json:"version"`
}

// Finding is all of one finding. Its texts are Markdown.
type Finding struct {
	ID           string       `json:"id"`
	EngagementID string       `json:"engagementId"`
	Ref          string       `json:"ref"`
	Title        string       `json:"title"`
	Severity     Severity     `json:"severity"`
	CVSS         *CVSS        `json:"cvss"`
	CWE          string       `json:"cwe"`
	OWASP        string       `json:"owasp"`
	State        FindingState `json:"state"`
	Status       string       `json:"status"`
	System       *SystemRef   `json:"system"`
	Affected     []string     `json:"affected"`
	References   []string     `json:"references"`
	Tags         []string     `json:"tags"`
	// Fields are what the engagement also wanted filled in, by their keys.
	Fields         map[string]any  `json:"fields"`
	Description    string          `json:"description"`
	Impact         string          `json:"impact"`
	Steps          string          `json:"steps"`
	Recommendation string          `json:"recommendation"`
	Evidence       []EvidenceEntry `json:"evidence"`
	Source         string          `json:"source"`
	Fingerprint    string          `json:"fingerprint"`
	CreatedBy      *Person         `json:"createdBy"`
	CreatedAt      time.Time       `json:"createdAt"`
	ReleasedAt     *time.Time      `json:"releasedAt"`
}

// EvidenceEntry is a piece of evidence by name. What is in it stays in Flawtrail.
type EvidenceEntry struct {
	ID       string       `json:"id"`
	Kind     EvidenceKind `json:"kind"`
	Caption  string       `json:"caption"`
	FileName string       `json:"fileName"`
	// Internal is only for the team, and not in the report.
	Internal  bool      `json:"internal"`
	CreatedAt time.Time `json:"createdAt"`
}

// Finding reads one finding.
func (c *Client) Finding(ctx context.Context, id string) (*Finding, error) {
	return get[*Finding](ctx, c, at("/api/v1/findings/%s", id), nil)
}

// NewFinding is a finding to hand in. Only the title is needed.
type NewFinding struct {
	// Title says what is wrong and where, in at most 300 letters.
	Title string `json:"title"`
	// Severity is what you propose. Empty: from the CVSS vector, or else medium.
	Severity Severity `json:"severity,omitempty"`
	// CVSSVector is a base vector of CVSS 3.1 or 4.0.
	CVSSVector string `json:"cvssVector,omitempty"`
	// CWE is a number, such as 639 or CWE-639.
	CWE string `json:"cwe,omitempty"`
	// OWASP is a category, such as A01:2021 or API1:2023.
	OWASP string `json:"owasp,omitempty"`
	// System is the key, the name or the id of the system. Needed only when the engagement has
	// several. When two have the same name, it takes the key or the id.
	System string `json:"system,omitempty"`
	// Affected are addresses, endpoints, hosts or components, at most 500.
	Affected []string `json:"affected,omitempty"`
	// References are links to advisories and the like.
	References []string `json:"references,omitempty"`
	// Fields are what the engagement also wants filled in, by key: see [EngagementDetails.FindingFields].
	Fields map[string]any `json:"fields,omitempty"`

	Description    Text `json:"description,omitzero"`
	Impact         Text `json:"impact,omitzero"`
	Steps          Text `json:"steps,omitzero"`
	Recommendation Text `json:"recommendation,omitzero"`

	// Evidence is at most [MaxEvidence] pieces. Send more with [Client.AddEvidence].
	Evidence []Evidence `json:"evidence,omitempty"`
	// Fingerprint is a name of your own for the problem. Another finding with the same one
	// adds to the first, instead of making a second.
	Fingerprint string `json:"fingerprint,omitempty"`
	// TemplateID is a template that fills in what you leave out.
	TemplateID string `json:"templateId,omitempty"`
}

// Submitted is what became of a finding.
type Submitted struct {
	FindingID    string `json:"findingId"`
	EngagementID string `json:"engagementId"`
	// Merged is whether it was added to one with the same fingerprint.
	Merged bool `json:"merged"`
	// State is triage, or draft for an app that writes in somebody's name.
	State         FindingState `json:"state"`
	Ref           string       `json:"ref"`
	AddedAffected int          `json:"addedAffected"`
	AddedEvidence int          `json:"addedEvidence"`
	// Message says it in words.
	Message string `json:"message"`
}

// Submit hands in a finding. It waits in triage until a person has read it, or becomes the
// draft of whoever signed in and chose Write in my name.
func (c *Client) Submit(ctx context.Context, engagementID string, f NewFinding) (*Submitted, error) {
	// A second time with a fingerprint only adds what is new, but evidence is always new.
	return post[*Submitted](ctx, c, at("/api/v1/engagements/%s/findings", engagementID), f, f.Fingerprint != "" && len(f.Evidence) == 0)
}
