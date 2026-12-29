package flawtrail

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// covered says for every call of the API which types this library has for it. When Flawtrail
// gets a new call or a new field, `go generate ./...` brings it into openapi/openapi.json, and
// the tests here fail until the library has it too.
var covered = map[string]struct {
	// call is the method of the client.
	call string
	// query are the names it can send, body what it sends, answer what it reads.
	query  url.Values
	body   any
	answer any
}{
	"GET /api/v1/me":                               {call: "Me", answer: Me{}},
	"GET /api/v1/engagements":                      {call: "Engagements", query: EngagementQuery{IncludeClosed: true}.values(), answer: []Engagement{}},
	"GET /api/v1/engagements/{id}":                 {call: "Engagement", answer: EngagementDetails{}},
	"GET /api/v1/engagements/{id}/findings":        {call: "Findings", query: FindingQuery{State: Draft}.values(), answer: []FindingSummary{}},
	"POST /api/v1/engagements/{id}/findings":       {call: "Submit", body: NewFinding{}, answer: Submitted{}},
	"GET /api/v1/findings/{id}":                    {call: "Finding", answer: Finding{}},
	"POST /api/v1/findings/{id}/evidence":          {call: "AddEvidence", body: EvidenceBatch{}, answer: AddedEvidence{}},
	"POST /api/v1/uploads":                         {call: "UploadPass", body: uploadFor{}, answer: UploadPass{}},
	"POST /api/v1/engagements/{id}/notes":          {call: "AddNote", body: NewNote{}, answer: Note{}},
	"GET /api/v1/engagements/{id}/log":             {call: "LogPage", query: LogQuery{From: time.Now(), To: time.Now(), Search: "x", After: "x", Limit: 1}.values(), answer: LogPage{}},
	"POST /api/v1/engagements/{id}/log":            {call: "AddLog", body: newLogEntries{}, answer: Logged{}},
	"PATCH /api/v1/engagements/{id}/log/{entryId}": {call: "FinishLog", body: LogEnd{}, answer: Finished{}},
	"POST /api/v1/engagements/{id}/imports":        {call: "ImportScan", body: Scan{}, answer: Imported{}},
	"POST /api/v1/inbox":                           {call: "Report", body: NewReport{}, answer: Reported{}},
	"GET /api/v1/inbox":                            {call: "Reports", query: stateQuery("x"), answer: []InboxReport{}},
	"GET /api/v1/tools":                            {call: "Tools", answer: []Tool{}},
	"POST /api/v1/tools/{name}":                    {call: "UseTool", answer: ToolAnswer{}},
	"POST /api/v1/engagements":                     {call: "CreateEngagement", body: NewEngagement{}, answer: CreatedEngagement{}},
	"GET /api/v1/engagements/{id}/changes":         {call: "Changes", query: ChangeQuery{Since: "x", IncludeOwn: true, Limit: 1}.values(), answer: Changes{}},
	"GET /api/v1/findings/{id}/changes":            {call: "FindingChanges", query: ChangeQuery{Since: "x", IncludeOwn: true, Limit: 1}.values(), answer: Changes{}},
	"PATCH /api/v1/findings/{id}":                  {call: "UpdateFinding", body: FindingUpdate{}, answer: UpdatedFinding{}},
	"POST /api/v1/findings/{id}/comments":          {call: "Comment", body: newComment{}, answer: Commented{}},
	"GET /api/v1/evidence/{id}":                    {call: "Evidence", query: EvidenceQuery{From: 1, Limit: 1}.values(), answer: EvidenceContent{}},
	"PATCH /api/v1/evidence/{id}":                  {call: "UpdateEvidence", body: EvidenceUpdate{}, answer: UpdatedEvidence{}},
	"DELETE /api/v1/evidence/{id}":                 {call: "RemoveEvidence", answer: RemovedEvidence{}},
	"GET /api/v1/engagements/{id}/leads":           {call: "Leads", query: LeadQuery{Done: true}.values(), answer: []Lead{}},
	"POST /api/v1/engagements/{id}/leads":          {call: "AddLead", body: newLead{}, answer: AddedLead{}},
	"PATCH /api/v1/leads/{id}":                     {call: "UpdateLead", body: LeadChange{}, answer: ChangedLead{}},
	"GET /api/v1/engagements/{id}/report":          {call: "ReadReport", query: ReportQuery{SectionID: "x"}.values(), answer: ReportText{}},
	"POST /api/v1/engagements/{id}/sections":       {call: "AddSection", body: NewSection{}, answer: WrittenSection{}},
	"PATCH /api/v1/sections/{id}":                  {call: "WriteSection", body: SectionText{}, answer: WrittenSection{}},
	"PATCH /api/v1/inbox/{id}":                     {call: "UpdateReport", body: ReportUpdate{}, answer: UpdatedReport{}},
	"POST /api/v1/requests/{id}/cancel":            {call: "CancelRequest", body: cancel{}, answer: CancelledRequest{}},
	"GET /api/v1/themes":                           {call: "Themes", answer: []Theme{}},
	"POST /api/v1/themes":                          {call: "CreateTheme", body: NewTheme{}, answer: SavedTheme{}},
	"POST /api/v1/themes/check":                    {call: "CheckTheme", body: ThemeCheck{}, answer: CheckedTheme{}},
	"GET /api/v1/themes/reference":                 {call: "ThemeReference", query: ThemeReferenceQuery{Topic: "x", Component: "x"}.values(), answer: ThemeReference{}},
	"GET /api/v1/themes/{id}":                      {call: "Theme", query: ThemeQuery{Files: []string{"x"}}.values(), answer: ThemeFiles{}},
	"PATCH /api/v1/themes/{id}":                    {call: "UpdateTheme", body: ThemeUpdate{}, answer: SavedTheme{}},
	"GET /api/v1/themes/{id}/export":               {call: "ThemeExport", answer: json.RawMessage{}},
	"GET /api/v1/themes/{id}/preview":              {call: "ThemePreview", query: ThemePreviewQuery{Findings: 5, From: 1, Page: 1}.values(), answer: []byte{}},
	"GET /api/v1/themes/{id}/assets/{asset}":       {call: "ThemeAsset", answer: []byte{}},
	"GET /api/v1/requests":                         {call: "Requests", query: stateQuery("x"), answer: []Request{}},
}

// lists are the values that the library has names for, by where the API has them.
var lists = map[string][]string{
	"severity": texts(Severities),
	"kind":     texts(EvidenceKinds),
	"tool":     texts(ScanTools),
	"GET /api/v1/engagements/{id}/findings state": texts(FindingStates),
	"GET /api/v1/inbox state":                     texts(ReportStates),
	"GET /api/v1/requests state":                  texts(RequestStates),
	"GET /api/v1/engagements includeClosed":       {"true", "false"},
	"POST /api/v1/engagements type":               EngagementTypes,
	"POST /api/v1/engagements scope kind":         ScopeKinds,
	"PATCH /api/v1/sections/{id} mode":            {string(Replace), string(Append)},
	"GET /api/v1/themes/reference topic":          texts(ThemeTopics),
	"for":                                         {"evidence", "theme"},
	"role":                                        SectionRoles,
}

func texts[T ~string](list []T) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = string(v)
	}
	return out
}

type schema struct {
	Properties map[string]schema `json:"properties"`
	Items      *schema           `json:"items"`
	Enum       []any             `json:"enum"`
}

type operation struct {
	Parameters []struct {
		Name   string
		In     string
		Schema schema
	}
	RequestBody struct {
		Content map[string]struct{ Schema schema }
	} `json:"requestBody"`
	Responses map[string]struct {
		Content map[string]struct{ Example json.RawMessage }
	}
}

func readOpenAPI(t *testing.T) map[string]operation {
	t.Helper()
	b, err := os.ReadFile("openapi/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]operation
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]operation{}
	for path, methods := range doc.Paths {
		for method, o := range methods {
			out[strings.ToUpper(method)+" "+path] = o
		}
	}
	return out
}

func TestEveryCallIsCovered(t *testing.T) {
	api := readOpenAPI(t)
	for name := range api {
		if _, ok := covered[name]; !ok {
			t.Errorf("the API has %s, and the library hasn't", name)
		}
	}
	client := reflect.TypeFor[*Client]()
	for name, c := range covered {
		if _, ok := api[name]; !ok {
			t.Errorf("the library has %s, and the API hasn't", name)
		}
		if _, ok := client.MethodByName(c.call); !ok {
			t.Errorf("%s: the client has no method %s", name, c.call)
		}
	}
}

func TestEveryParameterIsCovered(t *testing.T) {
	for name, o := range readOpenAPI(t) {
		var has []string
		for _, p := range o.Parameters {
			if p.In != "query" {
				continue
			}
			has = append(has, p.Name)
			sameList(t, name+" "+p.Name, p.Schema)
		}
		same(t, name+", the query", has, keysOf(covered[name].query))
	}
}

func TestEveryFieldIsCovered(t *testing.T) {
	for name, o := range readOpenAPI(t) {
		s := o.RequestBody.Content["application/json"].Schema
		if name == "POST /api/v1/tools/{name}" {
			// What a tool takes is up to the tool.
			continue
		}
		var body reflect.Type
		if c := covered[name]; c.body != nil {
			body = reflect.TypeOf(c.body)
		}
		sameFields(t, name, s, body)
	}
}

func sameFields(t *testing.T, where string, s schema, typ reflect.Type) {
	t.Helper()
	for typ != nil && (typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice) {
		typ = typ.Elem()
	}
	var has []string
	if typ != nil && typ.Kind() == reflect.Struct {
		for i := range typ.NumField() {
			f := typ.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" || !f.IsExported() {
				continue
			}
			has = append(has, name)
			p := s.Properties[name]
			sameList(t, where+" "+name, p)
			if p.Items != nil && p.Items.Properties != nil {
				sameFields(t, where+" "+name, *p.Items, f.Type)
			}
		}
	}
	same(t, where, keysOf(s.Properties), has)
}

// sameList holds the values that a field can have against those the library names.
func sameList(t *testing.T, where string, s schema) {
	t.Helper()
	if len(s.Enum) == 0 {
		return
	}
	var want []string
	for _, v := range s.Enum {
		want = append(want, v.(string))
	}
	has, ok := lists[where]
	if !ok {
		// Most mean the same everywhere.
		has = lists[where[strings.LastIndex(where, " ")+1:]]
	}
	same(t, "the values of "+where, want, has)
}

func TestEveryAnswerIsRead(t *testing.T) {
	for name, o := range readOpenAPI(t) {
		for status, r := range o.Responses {
			example := r.Content["application/json"].Example
			if len(example) == 0 {
				continue
			}
			out := reflect.New(reflect.TypeOf(covered[name].answer))
			d := json.NewDecoder(bytes.NewReader(example))
			d.DisallowUnknownFields()
			if err := d.Decode(out.Interface()); err != nil {
				t.Errorf("%s answers %s with something the library doesn't read: %v", name, status, err)
			}
			if out.Elem().IsZero() {
				t.Errorf("%s: nothing of the answer was read", name)
			}
		}
	}
}

func same(t *testing.T, where string, api, library []string) {
	t.Helper()
	for _, x := range api {
		if !slices.Contains(library, x) {
			t.Errorf("%s: the API has %q, and the library hasn't", where, x)
		}
	}
	for _, x := range library {
		if !slices.Contains(api, x) {
			t.Errorf("%s: the library has %q, and the API hasn't", where, x)
		}
	}
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
