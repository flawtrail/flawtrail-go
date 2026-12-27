package flawtrail

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text is a part of a finding, such as its description. Make one with [Plain] or [Markdown].
type Text struct {
	plain string
	doc   []node
}

// Plain is a text as it stands. Empty lines separate paragraphs, and lines that all start
// with "- " become a list.
func Plain(text string) Text { return Text{plain: strings.TrimSpace(text)} }

// Markdown is a text with headings, lists, tables, quotes, code, links, bold, italic and
// strike-through. The API takes no Markdown, so it is sent as a document. Pictures can't be
// in a text: send them as evidence.
func Markdown(text string) Text { return Text{doc: blocks(text, 0)} }

// IsZero is whether there is nothing in it.
func (t Text) IsZero() bool { return t.plain == "" && len(t.doc) == 0 }

// MarshalJSON writes it as the API takes it.
func (t Text) MarshalJSON() ([]byte, error) {
	if t.doc != nil {
		return json.Marshal(node{Type: "doc", Content: t.doc})
	}
	return json.Marshal(t.plain)
}

// node is a part of a document, in the form of ProseMirror.
type node struct {
	Type    string         `json:"type"`
	Attrs   map[string]any `json:"attrs,omitempty"`
	Content []node         `json:"content,omitempty"`
	Text    string         `json:"text,omitempty"`
	Marks   []mark         `json:"marks,omitempty"`
}

type mark struct {
	Type  string         `json:"type"`
	Attrs map[string]any `json:"attrs,omitempty"`
}

var (
	fenceLine   = regexp.MustCompile("^\\s*(`{3,}|~{3,})\\s*([\\w+#-]*)[^`]*$")
	itemLine    = regexp.MustCompile(`^\s*(?:([-*+•])|(\d{1,4})[.)])\s+(.*)$`)
	headingLine = regexp.MustCompile(`^(#{1,6})\s+(\S.*)$`)
	ruleLine    = regexp.MustCompile(`^(?:-{3,}|\*{3,}|_{3,})$`)
	cellRule    = regexp.MustCompile(`^:?-+:?$`)
	closing     = regexp.MustCompile(`\s+#+\s*$`)
)

// deepest is how many quotes can stand inside each other. Nobody writes more, and text that has
// thousands mustn't end the program.
const deepest = 20

// blocks reads Markdown the way Flawtrail does (packages/core/src/markdown.ts). depth is how
// many quotes it is inside of.
func blocks(text string, depth int) []node {
	lines := strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text), "\n")
	var out []node
	var paragraph []string
	// The list we are in, how far its items stand from the edge, the list inside its last
	// item, and the lines of the item that is being read.
	var list, inner *node
	var listAt int
	var item []string

	line := func(i int) string {
		if i < len(lines) {
			return lines[i]
		}
		return ""
	}
	endItem := func() {
		if list != nil && len(item) > 0 {
			to := list
			if inner != nil {
				to = inner
			}
			to.Content = append(to.Content, node{Type: "listItem", Content: []node{textBlock(joined(item))}})
		}
		item = nil
	}
	endInner := func() {
		if inner != nil && len(list.Content) > 0 {
			parent := &list.Content[len(list.Content)-1]
			parent.Content = append(parent.Content, *inner)
		}
		inner = nil
	}
	end := func() {
		endItem()
		if list != nil {
			endInner()
			if len(list.Content) > 0 {
				out = append(out, *list)
			}
		}
		list = nil
		if len(paragraph) > 0 {
			out = append(out, textBlock(joined(paragraph)))
		}
		paragraph = nil
	}
	isInner := func(l string) bool { return list != nil && indentOf(l) >= listAt+2 }

	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if m := fenceLine.FindStringSubmatch(l); m != nil {
			end()
			indent := indentOf(l)
			var code []string
			for i++; i < len(lines) && !closesFence(lines[i], m[1]); i++ {
				code = append(code, lines[i][min(indent, indentOf(lines[i])):])
			}
			if source := strings.Join(code, "\n"); strings.TrimSpace(source) != "" {
				n := node{Type: "codeBlock", Content: []node{{Type: "text", Text: source}}}
				if m[2] != "" {
					n.Attrs = map[string]any{"language": strings.ToLower(m[2])}
				}
				out = append(out, n)
			}
			continue
		}
		if strings.TrimSpace(l) == "" {
			for i+1 < len(lines) && strings.TrimSpace(lines[i+1]) == "" {
				i++
			}
			// An empty line between two items of one list doesn't end it.
			next := itemLine.FindStringSubmatch(line(i + 1))
			if list != nil && next != nil && (isInner(line(i+1)) || (next[2] != "") == (list.Type == "orderedList")) {
				endItem()
			} else {
				end()
			}
			continue
		}
		trimmed := strings.TrimSpace(l)
		if m := headingLine.FindStringSubmatch(trimmed); m != nil {
			end()
			out = append(out, node{Type: "heading", Attrs: map[string]any{"level": len(m[1])}, Content: inline(closing.ReplaceAllString(m[2], ""))})
			continue
		}
		if ruleLine.MatchString(trimmed) {
			end()
			out = append(out, node{Type: "horizontalRule"})
			continue
		}
		if strings.HasPrefix(trimmed, ">") {
			end()
			var quote []string
			for ; strings.HasPrefix(strings.TrimSpace(line(i)), ">"); i++ {
				quote = append(quote, unquoted(lines[i], depth == deepest))
			}
			i--
			if inside := blocks(strings.Join(quote, "\n"), depth+1); len(inside) > 0 {
				out = append(out, node{Type: "blockquote", Content: inside})
			}
			continue
		}
		if strings.Contains(trimmed, "|") && isTableRule(line(i+1)) {
			end()
			width := min(len(cells(l)), 12)
			rows := []node{tableRow(l, "tableHeader", width)}
			for i += 2; strings.Contains(line(i), "|"); i++ {
				rows = append(rows, tableRow(lines[i], "tableCell", width))
			}
			i--
			out = append(out, node{Type: "table", Content: rows})
			continue
		}
		m := itemLine.FindStringSubmatch(l)
		switch {
		case m != nil:
			fresh := node{Type: "bulletList"}
			if m[2] != "" {
				fresh.Type = "orderedList"
				if start, _ := strconv.Atoi(m[2]); start > 1 {
					fresh.Attrs = map[string]any{"start": start}
				}
			}
			if isInner(l) && (len(item) > 0 || len(list.Content) > 0) {
				endItem()
				if inner == nil || inner.Type != fresh.Type {
					endInner()
					inner = &fresh
				}
			} else {
				if list == nil || list.Type != fresh.Type {
					end()
					list = &fresh
					listAt = indentOf(l)
				}
				endItem()
				endInner()
			}
			item = []string{m[3]}
		case list != nil:
			item = append(item, l)
		default:
			paragraph = append(paragraph, l)
		}
	}
	end()
	return out
}

// unquoted takes the signs of a quote off a line: those that stand together, or all of them.
func unquoted(l string, all bool) string {
	l = strings.TrimLeftFunc(l, unicode.IsSpace)
	for strings.HasPrefix(l, ">") {
		l = l[1:]
		if all {
			l = strings.TrimLeftFunc(l, unicode.IsSpace)
		} else if r, size := utf8.DecodeRuneInString(l); unicode.IsSpace(r) {
			l = l[size:]
		}
	}
	return l
}

// closesFence is whether a line has only the sign that opened a block of code, at least as often.
func closesFence(l, opened string) bool {
	l = strings.TrimSpace(l)
	return len(l) >= len(opened) && strings.Trim(l, opened[:1]) == ""
}

func indentOf(l string) int {
	return len(l) - len(strings.TrimLeftFunc(l, unicode.IsSpace))
}

func textBlock(text string) node { return node{Type: "paragraph", Content: inline(text)} }

// joined makes the lines of one paragraph one. Two spaces or a backslash at the end of a line keep the break.
func joined(lines []string) string {
	var out strings.Builder
	for i, l := range lines {
		words := strings.TrimSpace(l)
		if i == len(lines)-1 {
			out.WriteString(words)
			break
		}
		if strings.HasSuffix(l, "  ") || strings.HasSuffix(l, `\`) {
			out.WriteString(strings.TrimSpace(strings.TrimSuffix(words, `\`)) + "\n")
		} else {
			out.WriteString(words + " ")
		}
	}
	return out.String()
}

// cells splits "| a | b |" into a and b.
func cells(line string) []string {
	s := strings.TrimPrefix(strings.TrimSpace(line), "|")
	var out []string
	var cell strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '|' {
			cell.WriteByte('|')
			i++
			continue
		}
		if s[i] == '|' {
			out = append(out, strings.TrimSpace(cell.String()))
			cell.Reset()
			continue
		}
		cell.WriteByte(s[i])
	}
	if rest := strings.TrimSpace(cell.String()); rest != "" || len(out) == 0 {
		out = append(out, rest)
	}
	return out
}

func isTableRule(line string) bool {
	if !strings.Contains(line, "-") {
		return false
	}
	for _, c := range cells(line) {
		if !cellRule.MatchString(c) {
			return false
		}
	}
	return true
}

func tableRow(line, kind string, width int) node {
	given := cells(line)
	row := node{Type: "tableRow"}
	for i := range width {
		text := ""
		if i < len(given) {
			text = given[i]
		}
		row.Content = append(row.Content, node{Type: kind, Content: []node{textBlock(text)}})
	}
	return row
}

// inline reads what is inside a line: bold, italic, struck through, code and links.
func inline(s string) []node {
	var out []node
	var plain strings.Builder
	flush := func() {
		for i, words := range strings.Split(plain.String(), "\n") {
			if i > 0 {
				out = append(out, node{Type: "hardBreak"})
			}
			if words != "" {
				out = append(out, node{Type: "text", Text: words})
			}
		}
		plain.Reset()
	}
	styled := func(inside, kind string, attrs map[string]any) {
		flush()
		for _, n := range inline(inside) {
			n.Marks = append(n.Marks, mark{Type: kind, Attrs: attrs})
			out = append(out, n)
		}
	}
	for i := 0; i < len(s); {
		rest := s[i:]
		switch {
		case rest[0] == '\\' && len(rest) > 1 && strings.IndexByte("\\`*_[]<>#+-.)|~", rest[1]) >= 0:
			plain.WriteByte(rest[1])
			i += 2
			continue
		case rest[0] == '`':
			ticks := len(rest) - len(strings.TrimLeft(rest, "`"))
			if n := strings.Index(rest[ticks:], rest[:ticks]); n > 0 && !strings.Contains(rest[ticks:ticks+n], "\n") {
				code := rest[ticks : ticks+n]
				// A space on both sides keeps a backtick inside apart from those around it.
				if ticks > 1 && strings.TrimSpace(code) != "" && strings.HasPrefix(code, " ") && strings.HasSuffix(code, " ") {
					code = code[1 : len(code)-1]
				}
				flush()
				out = append(out, node{Type: "text", Text: code, Marks: []mark{{Type: "code"}}})
				i += ticks + n + ticks
				continue
			}
			plain.WriteString(rest[:ticks])
			i += ticks
			continue
		case strings.HasPrefix(rest, "**"):
			if inside, ok := until(rest[2:], "**"); ok {
				// ***both***: the third star belongs to what is inside.
				if strings.HasPrefix(inside, "*") && strings.HasPrefix(rest[len(inside)+4:], "*") {
					inside += "*"
				}
				styled(inside, "bold", nil)
				i += len(inside) + 4
				continue
			}
			plain.WriteString("**")
			i += 2
			continue
		case strings.HasPrefix(rest, "~~"):
			if inside, ok := until(rest[2:], "~~"); ok {
				styled(inside, "strike", nil)
				i += len(inside) + 4
				continue
			}
		case rest[0] == '*':
			if inside, ok := until(rest[1:], "*"); ok && !startsOrEndsWithSpace(inside) && !strings.Contains(inside, "\n") {
				styled(inside, "italic", nil)
				i += len(inside) + 2
				continue
			}
		case rest[0] == '_':
			before, _ := utf8.DecodeLastRuneInString(s[:i])
			if inside, ok := until(rest[1:], "_"); ok && !isWord(before) && !startsOrEndsWithSpace(inside) && !strings.Contains(inside, "\n") {
				after, _ := utf8.DecodeRuneInString(rest[len(inside)+2:])
				if !isWord(after) {
					styled(inside, "italic", nil)
					i += len(inside) + 2
					continue
				}
			}
		case rest[0] == '[' || strings.HasPrefix(rest, "!["):
			if m := linkHere.FindStringSubmatch(rest); m != nil {
				// A picture is only its description here, and an address inside a repository leads nowhere.
				if m[1] == "" && isWebLink(m[3]) {
					styled(m[2], "link", map[string]any{"href": m[3]})
				} else {
					flush()
					out = append(out, inline(m[2])...)
				}
				i += len(m[0])
				continue
			}
		case rest[0] == '<':
			if m := autoLink.FindStringSubmatch(rest); m != nil {
				flush()
				out = append(out, node{Type: "text", Text: m[1], Marks: []mark{{Type: "link", Attrs: map[string]any{"href": m[1]}}}})
				i += len(m[0])
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(rest)
		plain.WriteString(rest[:size])
		i += size
	}
	flush()
	return out
}

var (
	linkHere = regexp.MustCompile(`^(!?)\[((?:\\.|[^\[\]\\\n])*)\]\(\s*<?([^\s<>()]+(?:\([^\s<>()]*\))?[^\s<>()]*)>?(?:\s+"[^"\n]*")?\s*\)`)
	autoLink = regexp.MustCompile(`^<(https?://[^\s<>]+)>`)
)

func isWebLink(s string) bool {
	s = strings.ToLower(s)
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")
}

// until is what stands before the next sign that isn't written with a backslash.
func until(s, sign string) (string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if strings.HasPrefix(s[i:], sign) {
			return s[:i], i > 0
		}
	}
	return "", false
}

func startsOrEndsWithSpace(s string) bool { return s != strings.TrimSpace(s) }

func isWord(r rune) bool {
	return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_')
}
