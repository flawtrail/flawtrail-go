package cli

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/flawtrail/flawtrail-go"
)

// A finding as a Markdown file, in the form that Flawtrail reads and writes itself
// (docs/MARKDOWN-FINDINGS.md there). It is read here because the API takes no such file.

// findingFile is a finding as somebody wrote it down.
type findingFile struct {
	title, cvss, cwe, owasp, system            string
	severity                                   flawtrail.Severity
	affected, references                       []string
	description, impact, steps, recommendation string
	proof                                      []proof
	fields                                     map[string]any
	fingerprint, template                      string
}

// over fills in from the file what a flag didn't say.
func (f *findingFile) over(file findingFile) {
	for _, p := range [][2]*string{{&f.title, &file.title}, {&f.cvss, &file.cvss}, {&f.cwe, &file.cwe}, {&f.owasp, &file.owasp}, {&f.system, &file.system},
		{&f.description, &file.description}, {&f.impact, &file.impact}, {&f.steps, &file.steps}, {&f.recommendation, &file.recommendation}} {
		if *p[0] == "" {
			*p[0] = *p[1]
		}
	}
	// With a vector and no severity of its own, the vector says how bad it is.
	if f.severity == "" {
		f.severity = file.severity
	}
	if f.affected == nil {
		f.affected = file.affected
	}
	if f.references == nil {
		f.references = file.references
	}
	f.proof = append(file.proof, f.proof...)
}

func (f *findingFile) finding() flawtrail.NewFinding {
	return flawtrail.NewFinding{
		Title: f.title, Severity: f.severity, CVSSVector: f.cvss, CWE: f.cwe, OWASP: f.owasp, System: f.system, Affected: f.affected, References: f.references, Fields: f.fields,
		Description: flawtrail.Markdown(f.description), Impact: flawtrail.Markdown(f.impact), Steps: flawtrail.Markdown(f.steps), Recommendation: flawtrail.Markdown(f.recommendation),
		Fingerprint: f.fingerprint, TemplateID: f.template,
	}
}

// sectionNames are what people call the parts, in English and Norwegian, as Flawtrail knows them.
var sectionNames = func() map[string]string {
	out := map[string]string{}
	for section, names := range map[string]string{
		"description":    "description|summary|overview|details|technical details|vulnerability details|vulnerability description|background|observation|observations|tldr|beskrivelse|sammendrag|oppsummering|detaljer|tekniske detaljer|observasjon|bakgrunn",
		"impact":         "impact|business impact|security impact|consequence|consequences|risk|konsekvens|konsekvenser|påvirkning|risiko",
		"steps":          "steps to reproduce|steps|step by step|reproduction|reproduction steps|how to reproduce|to reproduce|reproduce|proof of concept|poc|exploitation|exploit|attack scenario|fremgangsmåte|steg|steg for å gjenskape|slik gjenskapes det|gjenskape|reproduksjon",
		"recommendation": "recommendation|recommendations|remediation|remediation steps|mitigation|mitigations|fix|suggested fix|how to fix|solution|anbefaling|anbefalinger|anbefalt tiltak|tiltak|utbedring|løsning",
		"evidence":       "evidence|screenshots|screenshot|attachments|proof|bevis|skjermbilder|skjermbilde|vedlegg",
		"internal":       "internal evidence|intern dokumentasjon",
		"affected":       "affected|affected assets|affected asset|affected systems|affected hosts|affected host|affected urls|affected url|affected endpoints|affected endpoint|affected components|affected component|affected targets|affected resources|assets|targets|target|hosts|host|endpoints|endpoint|url|urls|location|locations|berørt|berørte systemer|berørte endepunkter|berørte mål|mål",
		"references":     "references|reference|links|further reading|resources|referanser|referanse|kilder|lenker",
		"severity":       "severity|risk rating|risk level|severity rating|alvorlighet|alvorlighetsgrad",
		"cvss":           "cvss|cvss vector|cvss score|cvss v3|cvss v3.1|cvss v4|cvss v4.0|cvss 3.1|cvss 4.0|cvss string|cvss-vektor|vector",
		"cwe":            "cwe|cwe id|cwe-id|weakness|svakhet",
		"owasp":          "owasp|owasp category|owasp top 10|owasp-kategori",
		"system":         "system|application|app|applikasjon",
		"title":          "title|name|tittel|navn",
	} {
		for _, n := range strings.Split(names, "|") {
			out[n] = section
		}
	}
	return out
}()

var (
	severityNames = map[string]flawtrail.Severity{
		"critical": flawtrail.Critical, "kritisk": flawtrail.Critical, "high": flawtrail.High, "høy": flawtrail.High, "medium": flawtrail.Medium, "moderate": flawtrail.Medium, "middels": flawtrail.Medium,
		"low": flawtrail.Low, "lav": flawtrail.Low, "info": flawtrail.Info, "informational": flawtrail.Info, "none": flawtrail.Info, "informasjon": flawtrail.Info,
	}
	letters     = regexp.MustCompile(`\pL+`)
	numbering   = regexp.MustCompile(`^(?:\d+(?:\.\d+)*[.)]?\s+)?[^\pL]*`)
	fencing     = regexp.MustCompile("^\\s*(`{3,}|~{3,})([^`]*)$")
	mdHeading   = regexp.MustCompile(`^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$`)
	boldName    = regexp.MustCompile(`^(?:\*\*|__)([^*_:\n]{2,40})(:?)\s*(?:\*\*|__)\s*(:?)\s*(.*)$`)
	property    = regexp.MustCompile(`^(?:[-*+]\s+)?(?:\*\*|__)?(\pL[\pL\d ._-]{0,30}?)(?:\*\*|__)?\s*:\s*(?:\*\*|__)?\s*(.+)$`)
	betweenProp = regexp.MustCompile(`\s+[·|•]\s+`)
	titleLevel  = regexp.MustCompile(`(?i)^\s*[\[(](critical|high|medium|low|info|kritisk|høy|middels|lav)[\])]\s*`)
	yamlKey     = regexp.MustCompile(`^([\pL_][\pL\d ._-]*?)[ \t]*:(?:[ \t]+(.*))?$`)
	yamlList    = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'[^']*'|[^,\s][^,]*`)
	yamlComment = regexp.MustCompile(`\s+#.*$`)
	bullet      = regexp.MustCompile(`^\s*(?:[-*+•]|\d{1,4}[.)])\s+`)
	comment     = regexp.MustCompile(`(?s)<!--.*?-->`)
	picture     = regexp.MustCompile(`!\[\[([^\[\]|\n]+)(?:\|[^\[\]\n]*)?\]\]|!\[((?:\\.|[^\[\]\\\n])*)\]\(\s*(?:<([^<>\n]+)>|([^()\n"]*(?:\([^()\n]*\)[^()\n"]*)*?))(?:\s+"([^"\n]*)")?\s*\)`)
	fileLink    = regexp.MustCompile(`^(?:[-*+]\s+)?\[((?:\\.|[^\[\]\\])*)\]\(\s*<?([^<>()\n]+?)>?\s*\)$`)
	webAddress  = regexp.MustCompile(`(?i)^(?:https?:|mailto:|data:|#)`)
	noCaption   = regexp.MustCompile(`(?i)^(?:\d+(?:x\d+)?|untitled(?: \d+)?|image\d*|img|alt text|screenshot|bilde|pasted image \d+|.*\.(?:png|jpe?g|gif|webp|svg|bmp))$`)
	saysHTTP    = regexp.MustCompile(`(?i)^(?:the )?(?:http )?(request|response|forespørsel|respons|svar)$`)
)

func nameOf(heading string) string {
	s := strings.NewReplacer("*", "", "_", " ", "`", "").Replace(strings.ToLower(heading))
	return strings.TrimRight(strings.Join(strings.Fields(numbering.ReplaceAllString(s, "")), " "), " :")
}

func severityIn(s string) flawtrail.Severity {
	for _, w := range letters.FindAllString(strings.ToLower(s), -1) {
		if v, ok := severityNames[w]; ok {
			return v
		}
	}
	return ""
}

// readFindingFile reads a finding. dir is where its pictures are looked for.
func readFindingFile(text, dir string) findingFile {
	r := &fileReader{dir: dir, parts: map[string]*strings.Builder{}}
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\x00", "").Replace(text)
	r.body(r.frontMatter(text))
	part := func(name string) string { return r.withoutPictures(r.text(name)) }
	r.description, r.impact, r.steps, r.recommendation = part("description"), part("impact"), part("steps"), part("recommendation")
	r.evidence(r.text("evidence"), false)
	r.evidence(r.text("internal"), true)
	if m := titleLevel.FindStringSubmatch(r.title); m != nil {
		r.title = strings.TrimSpace(r.title[len(m[0]):])
		if r.severity == "" {
			r.severity = severityIn(m[1])
		}
	}
	return r.findingFile
}

type fileReader struct {
	findingFile
	dir   string
	parts map[string]*strings.Builder
}

func (r *fileReader) text(section string) string {
	if b := r.parts[section]; b != nil {
		return strings.TrimSpace(b.String())
	}
	return ""
}

func (r *fileReader) write(section, line string) {
	if r.parts[section] == nil {
		r.parts[section] = &strings.Builder{}
	}
	r.parts[section].WriteString(line + "\n")
}

// fact keeps a property. It is false when the name means nothing here.
func (r *fileReader) fact(name string, values []string) bool {
	section := sectionNames[name]
	if name == "risk" || name == "risiko" {
		section = "severity"
	}
	var list []string
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" && v != "-" {
			list = append(list, v)
		}
	}
	first := ""
	if len(list) > 0 {
		first = list[0]
	}
	set := func(to *string, v string) {
		if *to == "" {
			*to = v
		}
	}
	switch section {
	case "title":
		set(&r.title, first)
	case "severity":
		if r.severity == "" {
			r.severity = severityIn(first)
		}
	case "cvss":
		// A score alone can't be kept, only the vector it comes from.
		if i := strings.Index(strings.ToUpper(first), "CVSS:"); i >= 0 {
			set(&r.cvss, strings.Fields(first[i:])[0])
		}
	case "cwe":
		set(&r.cwe, first)
	case "owasp":
		set(&r.owasp, first)
	case "system":
		set(&r.system, first)
	case "affected":
		r.affected = append(r.affected, list...)
	case "references":
		r.references = append(r.references, list...)
	default:
		return false
	}
	return true
}

// frontMatter reads the properties at the top, in the YAML that people write there: text,
// lists and quotes. It returns the rest.
func (r *fileReader) frontMatter(text string) string {
	first, rest, _ := strings.Cut(text, "\n")
	if strings.TrimRight(first, " \t") != "---" {
		return text
	}
	lines := strings.Split(rest, "\n")
	end := -1
	for i, l := range lines {
		if l = strings.TrimRight(l, " \t"); l == "---" || l == "..." {
			end = i
			break
		}
	}
	if end < 0 {
		return text
	}
	some := false
	for i := 0; i < end; i++ {
		m := yamlKey.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		some = true
		value := strings.TrimSpace(m[2])
		var more []string
		for i+1 < end && lines[i+1] != "" && (unicode.IsSpace(rune(lines[i+1][0])) || strings.HasPrefix(lines[i+1], "- ")) {
			i++
			more = append(more, strings.TrimSpace(lines[i]))
		}
		var values []string
		switch {
		case strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]"):
			for _, v := range yamlList.FindAllString(value[1:len(value)-1], -1) {
				values = append(values, scalar(v))
			}
		case regexp.MustCompile(`^[|>][+-]?$`).MatchString(value):
			values = []string{strings.Join(more, "\n")}
		case value != "":
			values = []string{scalar(strings.Join(append([]string{value}, more...), " "))}
		default:
			for _, l := range more {
				if v, ok := strings.CutPrefix(l, "-"); ok {
					values = append(values, scalar(v))
				}
			}
		}
		r.fact(nameOf(m[1]), values)
	}
	// Lines across the page, not properties.
	if !some {
		return text
	}
	return strings.Join(lines[end+1:], "\n")
}

var (
	doubleQuoted = regexp.MustCompile(`^("(?:[^"\\]|\\.)*")\s*(?:#.*)?$`)
	singleQuoted = regexp.MustCompile(`^'((?:[^']|'')*)'\s*(?:#.*)?$`)
)

func scalar(raw string) string {
	v := strings.TrimSpace(raw)
	if m := doubleQuoted.FindStringSubmatch(v); m != nil {
		var s string
		if json.Unmarshal([]byte(m[1]), &s) == nil {
			return s
		}
		return m[1][1 : len(m[1])-1]
	}
	if m := singleQuoted.FindStringSubmatch(v); m != nil {
		return strings.ReplaceAll(m[1], "''", "'")
	}
	if strings.HasPrefix(v, "#") {
		return ""
	}
	return yamlComment.ReplaceAllString(v, "")
}

// body reads the sections. What has no place of its own stays in the description, with its heading.
func (r *fileReader) body(text string) {
	section, at, fence := "description", 0, ""
	// The section that a heading below it ends, with the level of its own heading.
	for _, l := range strings.Split(outsideCode(text, func(s string) string { return comment.ReplaceAllString(s, "") }), "\n") {
		mark := ""
		if m := fencing.FindStringSubmatch(l); m != nil {
			mark = m[1]
		}
		inCode := fence != "" || mark != ""
		switch {
		case fence == "":
			fence = mark
		case mark != "" && mark[0] == fence[0] && len(mark) >= len(fence) && strings.TrimSpace(l) == mark:
			fence = ""
		}
		if inCode {
			r.write(section, l)
			continue
		}
		if m := mdHeading.FindStringSubmatch(l); m != nil {
			level := len(m[1])
			known := sectionNames[nameOf(m[2])]
			switch {
			case known != "" && known != "title" && (at == 0 || level <= at || section == "description"):
				section, at = known, level
				continue
			case r.title == "" && known == "" && at == 0:
				// The first heading, above all sections, is the title.
				r.title = strings.TrimSpace(strings.NewReplacer("**", "", "`", "").Replace(m[2]))
				continue
			case at > 0 && level <= at:
				section, at = "description", 0
			}
			r.write(section, l)
			continue
		}
		if m := boldName.FindStringSubmatch(strings.TrimSpace(l)); m != nil && (m[2] != "" || m[3] != "" || m[4] == "") {
			if known := sectionNames[nameOf(m[1])]; known != "" && isText(known) {
				section, at = known, 7
				r.write(section, m[4])
				continue
			}
		}
		if (section == "description" || at == 0) && r.properties(l) {
			continue
		}
		if !isText(section) {
			if v := strings.TrimSpace(bullet.ReplaceAllString(l, "")); v != "" && !strings.HasPrefix(v, "|") {
				r.fact(section, []string{strings.Trim(v, "`<>")})
			}
			continue
		}
		r.write(section, l)
	}
}

func isText(section string) bool {
	switch section {
	case "description", "impact", "steps", "recommendation", "evidence", "internal":
		return true
	}
	return false
}

// outsideCode changes a text, but not what is in blocks of code.
func outsideCode(text string, change func(string) string) string {
	var out, open []string
	fence := ""
	flush := func() {
		if len(open) > 0 {
			out = append(out, change(strings.Join(open, "\n")))
		}
		open = nil
	}
	for _, l := range strings.Split(text, "\n") {
		m := fencing.FindStringSubmatch(l)
		if fence == "" && m == nil {
			open = append(open, l)
			continue
		}
		flush()
		out = append(out, l)
		if fence == "" {
			fence = m[1]
		} else if m != nil && m[1][0] == fence[0] && len(m[1]) >= len(fence) && strings.TrimSpace(m[2]) == "" {
			fence = ""
		}
	}
	flush()
	return strings.Join(out, "\n")
}

// properties reads a line such as "**Severity:** High · **CVSS:** CVSS:3.1/…".
func (r *fileReader) properties(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" {
		return false
	}
	pairs := betweenProp.Split(line, -1)
	found := make([][]string, len(pairs))
	for i, p := range pairs {
		m := property.FindStringSubmatch(p)
		if m == nil {
			return false
		}
		if name := sectionNames[nameOf(m[1])]; name == "" || isText(name) {
			return false
		}
		found[i] = m
	}
	for _, m := range found {
		name, values := nameOf(m[1]), []string{m[2]}
		if s := sectionNames[name]; s == "affected" || s == "references" {
			values = strings.Split(m[2], ", ")
		}
		for i, v := range values {
			values[i] = strings.Trim(strings.TrimSpace(v), "`")
		}
		r.fact(name, values)
	}
	return true
}

// file is where a path in the finding leads.
func (r *fileReader) file(path string) string {
	path = strings.TrimSpace(path)
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(r.dir, filepath.FromSlash(strings.ReplaceAll(path, "%20", " ")))
}

func captionOf(texts ...string) string {
	for _, t := range texts {
		if t = strings.Join(strings.Fields(t), " "); t != "" && !noCaption.MatchString(t) {
			return shorten(t, 300)
		}
	}
	return ""
}

// withoutPictures takes the pictures out of a text and makes them proof, because a text in the
// API holds none.
func (r *fileReader) withoutPictures(text string) string {
	return strings.TrimSpace(outsideCode(text, func(s string) string {
		return picture.ReplaceAllStringFunc(s, func(all string) string {
			p, ok := r.picture(all, false)
			if !ok {
				return all
			}
			r.proof = append(r.proof, p)
			if p.caption == "" {
				return ""
			}
			return "(See the evidence: " + p.caption + ")"
		})
	}))
}

func (r *fileReader) picture(s string, internal bool) (proof, bool) {
	m := picture.FindStringSubmatch(s)
	if m == nil {
		return proof{}, false
	}
	path := m[1] + m[3] + strings.TrimSpace(m[4])
	if path == "" || webAddress.MatchString(path) {
		return proof{}, false
	}
	return proof{file: r.file(path), caption: captionOf(m[5], m[2]), internal: internal}, true
}

// evidence reads what stands under Evidence: blocks of code, pictures and linked files, with the
// heading or the line above as caption.
func (r *fileReader) evidence(text string, internal bool) {
	var said []string
	title := ""
	add := func(p proof) {
		for len(said) > 0 && said[len(said)-1] == "" {
			said = said[:len(said)-1]
		}
		near := ""
		if n := len(said); n > 0 {
			near = strings.TrimRight(strings.Trim(said[n-1], "*_ "), ": ")
		}
		response := saysHTTP.FindStringSubmatch(near)
		if response == nil && p.caption == "" && len(said) == 1 {
			p.caption = captionOf(near)
			said = nil
		} else if response != nil {
			said = said[:len(said)-1]
		}
		if p.caption == "" {
			p.caption = title
		}
		// Text that is no caption is worth keeping too.
		if note := strings.TrimSpace(strings.Join(said, "\n")); note != "" {
			r.proof = append(r.proof, proof{evidence: flawtrail.Evidence{Kind: flawtrail.Remark, Body: note, Internal: internal}})
		}
		said = nil
		if n := len(r.proof); n > 0 && p.evidence.Kind == flawtrail.HTTP && p.evidence.Request == "" {
			if last := &r.proof[n-1].evidence; last.Kind == flawtrail.HTTP && last.Response == "" && last.Internal == internal {
				last.Response = p.evidence.Response
				return
			}
		}
		if p.file == "" {
			p.evidence.Caption, p.evidence.Internal = p.caption, internal
		}
		r.proof = append(r.proof, p)
		title = ""
	}
	fence, language := "", ""
	var code []string
	endCode := func() {
		source := strings.Join(code, "\n")
		code, fence = nil, ""
		if strings.TrimSpace(source) == "" {
			return
		}
		e := flawtrail.Evidence{Kind: flawtrail.Output, Body: source}
		if request, response, ok := readHTTP(source); ok {
			e = flawtrail.Evidence{Kind: flawtrail.HTTP, Request: request, Response: response}
		} else if language == "http" {
			e = flawtrail.Evidence{Kind: flawtrail.HTTP, Request: source}
		}
		add(proof{evidence: e})
	}
	for _, l := range strings.Split(text, "\n") {
		m := fencing.FindStringSubmatch(l)
		switch {
		case fence != "":
			if m != nil && m[1][0] == fence[0] && len(m[1]) >= len(fence) && strings.TrimSpace(m[2]) == "" {
				endCode()
			} else {
				code = append(code, l)
			}
			continue
		case m != nil:
			fence, language = m[1], strings.ToLower(strings.TrimSpace(m[2]))
			continue
		}
		if h := mdHeading.FindStringSubmatch(l); h != nil {
			if note := strings.TrimSpace(strings.Join(said, "\n")); note != "" {
				r.proof = append(r.proof, proof{evidence: flawtrail.Evidence{Kind: flawtrail.Remark, Body: note, Caption: title, Internal: internal}})
			}
			said, title = nil, captionOf(strings.Trim(h[2], "*"))
			continue
		}
		if p, ok := r.picture(strings.TrimSpace(l), internal); ok {
			add(p)
			continue
		}
		if f := fileLink.FindStringSubmatch(strings.TrimSpace(l)); f != nil && !webAddress.MatchString(f[2]) {
			add(proof{file: r.file(f[2]), caption: captionOf(f[1]), internal: internal})
			continue
		}
		if strings.TrimSpace(l) != "" || len(said) > 0 {
			said = append(said, strings.TrimRight(l, " \t"))
		}
	}
	if fence != "" {
		endCode()
	}
	if note := strings.TrimSpace(strings.Join(said, "\n")); note != "" {
		r.proof = append(r.proof, proof{evidence: flawtrail.Evidence{Kind: flawtrail.Remark, Body: note, Caption: title, Internal: internal}})
	}
}
