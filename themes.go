package flawtrail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Report themes say what reports look like. Everything here takes the permission "Make and edit
// report themes", which needs Flawtrail 0.1.0-beta.19. What is written is a draft: no report
// changes before a person publishes it.

// Theme is a report theme.
type Theme struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// IsDefault is whether new engagements get it.
	IsDefault bool `json:"isDefault"`
	Archived  bool `json:"archived"`
	// Published is what reports use. Nil: nobody published it yet, so none can.
	Published *PublishedTheme `json:"published"`
	// Unpublished is whether the draft says something else than that.
	Unpublished bool `json:"unpublished"`
	// ChangedByAgent is there when an agent changed the draft and no person published or undid it.
	ChangedByAgent *ThemeChange `json:"changedByAgent"`
	UpdatedAt      time.Time    `json:"updatedAt"`
	// URL is where a person sees it, and publishes it.
	URL string `json:"url"`
}

// PublishedTheme is a version that reports use.
type PublishedTheme struct {
	Version int       `json:"version"`
	Date    time.Time `json:"date"`
}

// ThemeChange is who changed the draft last.
type ThemeChange struct {
	By string `json:"by"`
	// Via is the app or key, when By is a person.
	Via string    `json:"via"`
	At  time.Time `json:"at"`
}

// ThemeFiles is the draft of a theme, as files.
type ThemeFiles struct {
	Theme
	// Revision goes along when you change it.
	Revision string `json:"revision"`
	// Works is whether a person could publish it. If not, Issues says why.
	Works  bool         `json:"works"`
	Issues []ThemeIssue `json:"issues"`
	// Files are the texts, by their path: theme.json, styles.css, templates/document.vue.
	Files map[string]string `json:"files"`
	// OtherFiles are those that were left out, because others were asked for.
	OtherFiles []ThemeFileSize `json:"otherFiles"`
	// Assets are the pictures and fonts. [Client.ThemeAsset] fetches one.
	Assets  []ThemeAsset `json:"assets"`
	Message string       `json:"message"`
}

// ThemeFileSize is a file that isn't in the answer.
type ThemeFileSize struct {
	File       string `json:"file"`
	Characters int    `json:"characters"`
}

// ThemeIssue is something wrong in a file. Line and Column count from 1, and are 0 when it isn't
// about a place.
type ThemeIssue struct {
	File    string `json:"file"`
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
	Message string `json:"message"`
}

// ThemeAsset is a picture or a font.
type ThemeAsset struct {
	ID string `json:"id"`
	// File is its path in the theme's folder, and Name what it was called when somebody sent it.
	File string `json:"file"`
	Name string `json:"name"`
	// Type is the media type, such as font/woff2.
	Type   string `json:"type"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	// License is that of a font, when somebody said it.
	License string `json:"license"`
}

// Themes lists the report themes, without archived ones.
func (c *Client) Themes(ctx context.Context) ([]Theme, error) {
	return get[[]Theme](ctx, c, "/api/v1/themes", nil)
}

// ThemeQuery is what to read of a theme.
type ThemeQuery struct {
	// Files are only these. Empty: all.
	Files []string
}

func (q ThemeQuery) values() url.Values {
	v := url.Values{}
	if len(q.Files) > 0 {
		v.Set("files", strings.Join(q.Files, ","))
	}
	return v
}

// Theme reads the draft of a theme.
func (c *Client) Theme(ctx context.Context, id string, q ThemeQuery) (*ThemeFiles, error) {
	return get[*ThemeFiles](ctx, c, at("/api/v1/themes/%s", id), q.values())
}

// ThemeAsset fetches one of a theme's pictures or fonts.
func (c *Client) ThemeAsset(ctx context.Context, themeID, assetID string) ([]byte, error) {
	return get[[]byte](ctx, c, at("/api/v1/themes/%s/assets/%s", themeID, assetID), nil)
}

// ThemeExport reads the draft as one file, as somebody exports it in Flawtrail.
func (c *Client) ThemeExport(ctx context.Context, id string) (json.RawMessage, error) {
	return get[json.RawMessage](ctx, c, at("/api/v1/themes/%s/export", id), nil)
}

// ThemePreviewQuery is which pages to draw.
type ThemePreviewQuery struct {
	// Findings is how many the made-up report has: 5, or 50. 0 is 5.
	Findings int
	// From is the first page. A picture has 12 of them.
	From int
	// Page is only this one, larger.
	Page int
}

func (q ThemePreviewQuery) values() url.Values {
	v := url.Values{}
	for name, n := range map[string]int{"findings": q.Findings, "from": q.From, "page": q.Page} {
		if n > 0 {
			v.Set(name, strconv.Itoa(n))
		}
	}
	return v
}

// ThemePreview draws the pages that the draft makes of a made-up report, as a PNG. It can take
// half a minute.
func (c *Client) ThemePreview(ctx context.Context, id string, q ThemePreviewQuery) ([]byte, error) {
	return get[[]byte](ctx, c, at("/api/v1/themes/%s/preview", id), q.values())
}

// ThemeTopic is a part of the reference.
type ThemeTopic string

// ThemeTopics are all of them.
var ThemeTopics = []ThemeTopic{"files", "values", "settings", "templates", "language", "data", "components", "css", "words", "word"}

// ThemeReferenceQuery is what to read of the reference.
type ThemeReferenceQuery struct {
	// Topic is "files" when it is empty.
	Topic ThemeTopic
	// Component is a built-in component to read about instead, such as severity-summary.
	Component string
}

func (q ThemeReferenceQuery) values() url.Values {
	v := url.Values{}
	if q.Topic != "" {
		v.Set("topic", string(q.Topic))
	}
	if q.Component != "" {
		v.Set("component", q.Component)
	}
	return v
}

// ThemeReference is how themes are written.
type ThemeReference struct {
	Topic ThemeTopic `json:"topic"`
	// Component is there instead of Topic when you asked for one.
	Component string `json:"component"`
	Text      string `json:"text"`
}

// ThemeReference says how the files of a theme are written, for this version of Flawtrail.
func (c *Client) ThemeReference(ctx context.Context, q ThemeReferenceQuery) (*ThemeReference, error) {
	return get[*ThemeReference](ctx, c, "/api/v1/themes/reference", q.values())
}

// ThemeUpload is a picture or font that was sent with [Client.UploadForTheme].
type ThemeUpload struct {
	// ID is what the theme calls it: the assetId in a value.
	ID     string `json:"id"`
	FileID string `json:"fileId"`
}

// NewTheme is a theme to make: from files, from one as a file, from another one, or from nothing.
type NewTheme struct {
	// Name can be left out when theme.json has one.
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	// From is the id of a theme to start from.
	From string `json:"from,omitempty"`
	// File is a theme as one file.
	File string `json:"file,omitempty"`
	// Files are texts, by their path. What is under assets/ is base64.
	Files map[string]*string `json:"files,omitempty"`
	// Values are single ones of theme.json, such as colors.primary.
	Values map[string]any `json:"values,omitempty"`
	Assets []ThemeUpload  `json:"assets,omitempty"`
}

// ThemeUpdate is what to change about a draft.
type ThemeUpdate struct {
	// Revision is the one you read. When somebody changed the theme since, nothing is written.
	Revision string `json:"revision"`
	// Name and Description are only taken while the theme isn't published.
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	// Files are only those that change. nil removes one.
	Files  map[string]*string `json:"files,omitempty"`
	Values map[string]any     `json:"values,omitempty"`
	Assets []ThemeUpload      `json:"assets,omitempty"`
	// Replace is whether Files are all that the theme has. Pictures and fonts that theme.json still
	// names stay without being sent.
	Replace bool `json:"replace,omitempty"`
}

// SavedTheme is a theme after a change.
type SavedTheme struct {
	ThemeID  string `json:"themeId"`
	Name     string `json:"name"`
	Revision string `json:"revision"`
	// Changed are the files that say something else now.
	Changed []string     `json:"changed"`
	Works   bool         `json:"works"`
	Issues  []ThemeIssue `json:"issues"`
	// Notes are what does nothing, such as a value with a typing error in its name.
	Notes []ThemeIssue `json:"notes"`
	// Assets have no size and no hash here.
	Assets  []ThemeAsset `json:"assets"`
	URL     string       `json:"url"`
	Message string       `json:"message"`
}

// CreateTheme makes a theme, as a draft that nobody can choose before a person publishes it.
func (c *Client) CreateTheme(ctx context.Context, t NewTheme) (*SavedTheme, error) {
	return post[*SavedTheme](ctx, c, "/api/v1/themes", t, false)
}

// UpdateTheme changes the draft of a theme. When somebody else did since you read it, nothing is
// written: see [ThemeNow].
func (c *Client) UpdateTheme(ctx context.Context, id string, u ThemeUpdate) (*SavedTheme, error) {
	return patch[*SavedTheme](ctx, c, at("/api/v1/themes/%s", id), u, false)
}

// ThemeCheck is what to look at: a theme as it is, or with these changes in it.
type ThemeCheck struct {
	// ThemeID can be left out when Files are all of one.
	ThemeID string             `json:"themeId,omitempty"`
	Files   map[string]*string `json:"files,omitempty"`
	Values  map[string]any     `json:"values,omitempty"`
	Assets  []ThemeUpload      `json:"assets,omitempty"`
	Replace bool               `json:"replace,omitempty"`
}

// CheckedTheme is what is wrong with a theme.
type CheckedTheme struct {
	Works   bool         `json:"works"`
	Issues  []ThemeIssue `json:"issues"`
	Notes   []ThemeIssue `json:"notes"`
	Message string       `json:"message"`
}

// CheckTheme says what is wrong with a theme, and saves nothing.
func (c *Client) CheckTheme(ctx context.Context, t ThemeCheck) (*CheckedTheme, error) {
	return post[*CheckedTheme](ctx, c, "/api/v1/themes/check", t, true)
}

// NowTheme is what a theme says after somebody changed it.
type NowTheme struct {
	Revision string `json:"revision"`
	// ChangedFiles are those that somebody changed since. Nil when that isn't known any more.
	ChangedFiles []string `json:"changedFiles"`
	// Files is what is in them now.
	Files map[string]string `json:"files"`
}

// ThemeNow is what a theme says now, when an error says that somebody changed it since you read it.
func ThemeNow(err error) (now *NowTheme, changed bool) {
	raw, ok := Changed(err)
	if !ok || json.Unmarshal(raw, &now) != nil || now == nil {
		return nil, false
	}
	return now, true
}

// ThemeIssues are what was wrong with files that the server refused.
func ThemeIssues(err error) []ThemeIssue {
	var e *Error
	var data struct{ Issues []ThemeIssue }
	if !errors.As(err, &e) || e.Status != http.StatusBadRequest || json.Unmarshal(e.Data, &data) != nil {
		return nil
	}
	return data.Issues
}

// SameName is the id of the theme that has the name already, when that is why none was made.
func SameName(err error) string {
	var e *Error
	var data struct{ ID string }
	if !errors.As(err, &e) || e.Status != http.StatusConflict || json.Unmarshal(e.Data, &data) != nil {
		return ""
	}
	return data.ID
}

func (i ThemeIssue) String() string {
	switch {
	case i.Line > 0 && i.Column > 0:
		return fmt.Sprintf("%s:%d:%d: %s", i.File, i.Line, i.Column, i.Message)
	case i.Line > 0:
		return fmt.Sprintf("%s:%d: %s", i.File, i.Line, i.Message)
	}
	return i.File + ": " + i.Message
}
