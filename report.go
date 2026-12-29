package flawtrail

import (
	"context"
	"net/url"
)

// ReportText is the report of an engagement around its findings. Reading and writing it takes the
// permission Edit the report.
type ReportText struct {
	EngagementID string `json:"engagementId"`
	Title        string `json:"title"`
	// Language is the one to write in, such as en or nb.
	Language string `json:"language"`
	CanWrite bool   `json:"canWrite"`
	// Why says why you can't write in it.
	Why      string    `json:"why"`
	Sections []Section `json:"sections"`
}

// SectionRoles are what a section can be, so that the report's theme finds it.
var SectionRoles = []string{"executive-summary", "introduction", "scope", "method", "findings", "recommendations", "conclusion", "appendix", ""}

// Section is a part of the report, such as the executive summary.
type Section struct {
	ID    string `json:"sectionId"`
	Title string `json:"title"`
	// Role is what the section is, whatever it is called: one of [SectionRoles], or empty. Empty too
	// from a Flawtrail up to 0.1.0-beta.18.
	Role string `json:"role"`
	// Text is Markdown. A line such as {{keep 1: Component, findings-table}} stands for something
	// that stays as it is: leave it where it belongs. Empty when it was too long, and Note says so.
	Text string `json:"text"`
	// Keeps are what those lines stand for.
	Keeps []string `json:"keeps"`
	// Revision goes along when you write in it.
	Revision string `json:"revision"`
	// GuideOnly is whether the text only says what belongs here.
	GuideOnly bool   `json:"guideOnly"`
	Note      string `json:"note"`
	// ChangedBy is an agent whose changes nobody has read yet.
	ChangedBy     string `json:"changedBy"`
	WaitsToBeRead bool   `json:"waitsToBeRead"`
}

// ReportQuery is what to read of a report.
type ReportQuery struct {
	// SectionID is only this section. Empty: all.
	SectionID string
}

func (q ReportQuery) values() url.Values {
	v := url.Values{}
	if q.SectionID != "" {
		v.Set("section", q.SectionID)
	}
	return v
}

// ReadReport reads the sections of the report. To put something in the inbox, use [Client.Report].
func (c *Client) ReadReport(ctx context.Context, engagementID string, q ReportQuery) (*ReportText, error) {
	return get[*ReportText](ctx, c, at("/api/v1/engagements/%s/report", engagementID), q.values())
}

// SectionMode is whether a text takes the place of what is there.
type SectionMode string

// The modes.
const (
	Replace SectionMode = "replace"
	Append  SectionMode = "append"
)

// SectionText is what to write in a section.
type SectionText struct {
	// Revision is the one you read. When somebody changed the section since, nothing is written.
	Revision string `json:"revision"`
	// Text is Markdown.
	Text string `json:"text"`
	// Mode is Replace when it is empty.
	Mode SectionMode `json:"mode,omitempty"`
	// Role says what the section is, one of [SectionRoles]. Nil leaves it.
	Role *string `json:"role,omitempty"`
}

// WrittenSection is a section after you wrote in it.
type WrittenSection struct {
	Section
	EngagementID string `json:"engagementId"`
	// Changed is false when it said that already.
	Changed bool   `json:"changed"`
	Message string `json:"message"`
}

// WriteSection writes the text of a section, or adds to the end of it.
func (c *Client) WriteSection(ctx context.Context, sectionID string, s SectionText) (*WrittenSection, error) {
	return patch[*WrittenSection](ctx, c, at("/api/v1/sections/%s", sectionID), s, false)
}

// NewSection is a section to add to the report.
type NewSection struct {
	Title string `json:"title"`
	// Text is Markdown.
	Text string `json:"text"`
	// After is the id of the section it comes after, or "start". Empty: it comes last.
	After string `json:"after,omitempty"`
	// Role says what the section is, one of [SectionRoles].
	Role string `json:"role,omitempty"`
}

// AddSection adds a section to the report.
func (c *Client) AddSection(ctx context.Context, engagementID string, s NewSection) (*WrittenSection, error) {
	return post[*WrittenSection](ctx, c, at("/api/v1/engagements/%s/sections", engagementID), s, false)
}
