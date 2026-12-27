package cli

import (
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
)

const (
	bold   = "1"
	dim    = "2"
	red    = "31"
	green  = "32"
	yellow = "33"
	blue   = "34"
)

// paint writes a text in a colour, in a terminal that has them. The text says it all without.
func (a *app) paint(style, text string) string {
	if !a.colour || text == "" {
		return text
	}
	return "\x1b[" + style + "m" + text + "\x1b[0m"
}

func severityStyle(s flawtrail.Severity) string {
	switch s {
	case flawtrail.Critical:
		return bold + ";" + red
	case flawtrail.High:
		return red
	case flawtrail.Medium:
		return yellow
	case flawtrail.Low:
		return blue
	}
	return ""
}

// words makes "changes_requested" readable.
func words(s string) string { return strings.ReplaceAll(s, "_", " ") }

// cell is one field of a table.
type cell struct{ text, style string }

type table struct {
	heads []string
	rows  [][]cell
	// wide is the column that gives way when the terminal is too narrow.
	wide int
}

func (t *table) add(cells ...any) {
	row := make([]cell, len(cells))
	for i, c := range cells {
		switch c := c.(type) {
		case cell:
			row[i] = c
		case string:
			row[i] = cell{text: c}
		}
		// What was written by others stays on its line, and out of the terminal's controls.
		row[i].text = strings.Join(strings.Fields(web.Plain(row[i].text)), " ")
	}
	t.rows = append(t.rows, row)
}

func (a *app) table(w io.Writer, t *table) {
	widths := make([]int, len(t.heads))
	for i, h := range t.heads {
		widths[i] = utf8.RuneCountInString(h)
		for _, r := range t.rows {
			widths[i] = max(widths[i], utf8.RuneCountInString(r[i].text))
		}
	}
	total := 2 * (len(widths) - 1)
	for _, n := range widths {
		total += n
	}
	if a.width > 0 && total > a.width {
		widths[t.wide] = max(widths[t.wide]-(total-a.width), 12)
	}
	line := func(cells []cell) {
		var b strings.Builder
		for i, c := range cells {
			text := shorten(c.text, widths[i])
			b.WriteString(a.paint(c.style, text))
			if i < len(cells)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(text)+2))
			}
		}
		fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
	}
	heads := make([]cell, len(t.heads))
	for i, h := range t.heads {
		heads[i] = cell{h, dim}
	}
	line(heads)
	for _, r := range t.rows {
		line(r)
	}
}

func shorten(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:max(n-1, 0)]) + "…"
}

// facts prints names with their values, and leaves out what is empty.
func (a *app) facts(w io.Writer, pairs ...string) {
	width := 0
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			width = max(width, utf8.RuneCountInString(pairs[i]))
		}
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] == "" {
			continue
		}
		name := pairs[i] + strings.Repeat(" ", width-utf8.RuneCountInString(pairs[i]))
		value := strings.ReplaceAll(web.Plain(pairs[i+1]), "\n", "\n"+strings.Repeat(" ", width+2))
		fmt.Fprintf(w, "%s  %s\n", a.paint(dim, name), value)
	}
}

func day(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format(time.DateOnly)
}

func period(start, end *time.Time) string {
	switch {
	case start == nil && end == nil:
		return ""
	case end == nil:
		return "from " + day(start)
	case start == nil:
		return "until " + day(end)
	}
	return day(start) + " to " + day(end)
}

// moment is a time on this computer's clock.
func moment(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

func count(n int, one, more string) string {
	if n == 1 {
		return "one " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

func capital(s string) string {
	if s == "" {
		return s
	}
	r, size := utf8.DecodeRuneInString(s)
	return strings.ToUpper(string(r)) + s[size:]
}
