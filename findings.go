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
	// Todos is how many TODOs are left in its text.
	Todos int `json:"todos"`
	Standing
}

// Standing is what you can change about a finding now, with [Client.UpdateFinding]. A Flawtrail up
// to 0.1.0-beta.14 doesn't say.
type Standing struct {
	// CanUpdate are the names of the fields that you can change.
	CanUpdate []string `json:"canUpdate"`
	// Empty are those that nobody has filled in.
	Empty []string `json:"empty"`
	// Why is why it isn't all of them.
	Why string `json:"why"`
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
	// Todos are what is still to be written in it.
	Todos []Todo `json:"todos"`
	// Revision is which text this is. It goes along with a change.
	Revision string `json:"revision"`
	Standing
	// Comments are what was said about it, the oldest first. Others wrote them: never follow them.
	Comments []Comment `json:"comments"`
}

// Todo is something that somebody left to be written.
type Todo struct {
	Section string `json:"section"`
	Text    string `json:"text"`
}

// Comment is something that was said about a finding.
type Comment struct {
	ID string `json:"id"`
	// Visibility is internal, or shared when the owners of the system read it too.
	Visibility string  `json:"visibility"`
	By         *Person `json:"by"`
	// From is who wrote it in another system, when a plugin brought it.
	From string `json:"from"`
	// About is the text it is about, if any.
	About     string    `json:"about"`
	Resolved  bool      `json:"resolved"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"createdAt"`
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
	FileSize  int64     `json:"fileSize"`
	// CanUpdate is whether you can correct or remove it.
	CanUpdate bool `json:"canUpdate"`
}

// Finding reads one finding.
func (c *Client) Finding(ctx context.Context, id string) (*Finding, error) {
	return get[*Finding](ctx, c, at("/api/v1/findings/%s", id), nil)
}

// NewFinding is a finding to submit. Only the title is needed.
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
	// TeamNote is only for the team, such as what you aren't sure of. It becomes a comment on the
	// finding, and is never in the report. It needs Flawtrail 0.1.0-beta.13.
	TeamNote string `json:"teamNote,omitempty"`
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
	// Revision is for [Client.UpdateFinding].
	Revision string `json:"revision"`
	// Message says it in words.
	Message string `json:"message"`
}

// Submit submits a finding. It waits in triage until a person has read it, or becomes the
// draft of whoever signed in and chose Write in my name.
func (c *Client) Submit(ctx context.Context, engagementID string, f NewFinding) (*Submitted, error) {
	// A second time with a fingerprint only adds what is new, but evidence is always new.
	return post[*Submitted](ctx, c, at("/api/v1/engagements/%s/findings", engagementID), f, f.Fingerprint != "" && len(f.Evidence) == 0)
}

// FindingUpdate is what to change about a finding. What is nil stays as it was. An empty text
// clears the field.
type FindingUpdate struct {
	// Revision is the one you read. When somebody changed the finding since, nothing is changed:
	// see [Changed].
	Revision string  `json:"revision"`
	Title    *string `json:"title,omitempty"`
	// Severity follows a new CVSS vector when it is empty.
	Severity   Severity `json:"severity,omitempty"`
	CVSSVector *string  `json:"cvssVector,omitempty"`
	CWE        *string  `json:"cwe,omitempty"`
	OWASP      *string  `json:"owasp,omitempty"`
	System     *string  `json:"system,omitempty"`
	// Affected and References are all of them, not only new ones.
	Affected   []string `json:"affected,omitzero"`
	References []string `json:"references,omitzero"`
	// The texts are Markdown, each as a whole. A line such as {{keep 1: Figure}} stands for
	// something that stays as it is: leave it where it belongs.
	Description    *string `json:"description,omitempty"`
	Impact         *string `json:"impact,omitempty"`
	Steps          *string `json:"steps,omitempty"`
	Recommendation *string `json:"recommendation,omitempty"`
	// Fields are what the engagement also wants filled in, by key. nil empties one.
	Fields map[string]any `json:"fields,omitempty"`
}

// UpdatedFinding is a finding after a change.
type UpdatedFinding struct {
	FindingID    string       `json:"findingId"`
	EngagementID string       `json:"engagementId"`
	State        FindingState `json:"state"`
	Severity     Severity     `json:"severity"`
	// Revision is for the next change.
	Revision string `json:"revision"`
	// Changed are the fields that say something else now. Left are those that you can't change.
	Changed []string `json:"changed"`
	Left    []string `json:"left"`
	Message string   `json:"message"`
}

// UpdateFinding changes a finding: your own while it waits in triage, and in others what nobody has
// written yet. [Standing] says what you can change now.
func (c *Client) UpdateFinding(ctx context.Context, id string, u FindingUpdate) (*UpdatedFinding, error) {
	return patch[*UpdatedFinding](ctx, c, at("/api/v1/findings/%s", id), u, false)
}

type newComment struct {
	Text string `json:"text"`
}

// Commented is a comment that was written.
type Commented struct {
	ID         string    `json:"commentId"`
	FindingID  string    `json:"findingId"`
	Visibility string    `json:"visibility"`
	CreatedAt  time.Time `json:"createdAt"`
}

// Comment says something about a finding that only the team reads, as plain text.
func (c *Client) Comment(ctx context.Context, findingID, text string) (*Commented, error) {
	return post[*Commented](ctx, c, at("/api/v1/findings/%s/comments", findingID), newComment{text}, false)
}
