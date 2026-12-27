package secrets

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// A Finder looks for more than [Hide] does: also for patterns of your own.
// The zero value has none.
type Finder struct {
	own []pattern
}

// ReadPatterns reads patterns of your own: one regular expression on each line, in the
// syntax of Go (https://pkg.go.dev/regexp/syntax). With a group in parentheses only that
// is taken out, otherwise all that matches. Empty lines and lines that start with # are
// skipped.
func ReadPatterns(r io.Reader) (*Finder, error) {
	f := &Finder{}
	lines := bufio.NewScanner(r)
	for n := 1; lines.Scan(); n++ {
		line := strings.TrimSpace(strings.TrimPrefix(lines.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		re, err := regexp.Compile(line)
		if err != nil {
			return nil, fmt.Errorf("line %d isn't a pattern: %w", n, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("line %d also matches where there is nothing, so it would hide everything", n)
		}
		f.own = append(f.own, pattern{what: "something your own patterns hide", re: re})
	}
	return f, lines.Err()
}

// Count is how many patterns of your own there are.
func (f *Finder) Count() int {
	if f == nil {
		return 0
	}
	return len(f.own)
}

// Hide is [Hide] with your own patterns too.
func (f *Finder) Hide(text string) (string, []string) {
	text, found := Hide(text)
	if f == nil {
		return text, found
	}
	for _, p := range f.own {
		var out strings.Builder
		last := 0
		for _, m := range p.re.FindAllStringSubmatchIndex(text, -1) {
			from, to := m[0], m[1]
			if len(m) > 2 && m[2] >= 0 {
				from, to = m[2], m[3]
			}
			if from < last || from == to || text[from:to] == Mark {
				continue
			}
			out.WriteString(text[last:from] + Mark)
			last = to
			found = with(found, p.what)
		}
		text = out.String() + text[last:]
	}
	return text, found
}

// HideArgs writes a command as one line, as somebody would type it, without its secrets.
//
// Where [Finder.Hide] only sees text, this knows where an argument ends: a password with a
// space or a quote in it is taken out as a whole.
func (f *Finder) HideArgs(args []string, quote func(string) string) (string, []string) {
	if len(args) == 0 {
		return "", nil
	}
	var found []string
	safe := make([]string, len(args))
	for i, arg := range args {
		safe[i] = arg
		// After sh -c comes a whole command, with quotes of its own.
		if i == 0 || isCommandFlag.MatchString(args[i-1]) || !strings.ContainsFunc(arg, func(r rune) bool { return isSpace(r) || r == '"' || r == '\'' }) {
			continue
		}
		var what []string
		safe[i], what = f.hideWhole(args[0], args[i-1], arg)
		for _, w := range what {
			found = with(found, w)
		}
	}
	quoted := make([]string, len(safe))
	for i, s := range safe {
		quoted[i] = quote(s)
	}
	text, more := f.Hide(strings.Join(quoted, " "))
	for _, w := range more {
		found = with(found, w)
	}
	return text, found
}

var isCommandFlag = regexp.MustCompile(`(?i)^(?:-[a-z]*c|/c|/k|-command)$`)

// hideWhole looks at one argument as if it had no spaces and quotes, with the one before it.
func (f *Finder) hideWhole(tool, before, arg string) (string, []string) {
	// One byte for one byte, so that places in both are the same.
	plain := []byte(arg)
	for i, r := range arg {
		if isSpace(r) || r == '"' || r == '\'' {
			for k := i; k < i+len(string(r)); k++ {
				plain[k] = 'x'
			}
		}
	}
	context := tool + " " + before + " "
	if strings.ContainsFunc(before, isSpace) {
		context = tool + " "
	}
	hidden, found := hide(context+string(plain), func(p pattern) bool { return !p.spaces })
	if !strings.HasPrefix(hidden, context) || len(found) == 0 {
		return arg, nil
	}
	hidden = hidden[len(context):]
	from := 0
	for from < len(hidden) && from < len(plain) && hidden[from] == plain[from] {
		from++
	}
	if from == len(plain) {
		return arg, nil
	}
	to := len(plain)
	for k := len(hidden); to > from && k > from && hidden[k-1] == plain[to-1]; {
		to--
		k--
	}
	return arg[:from] + Mark + arg[to:], found
}
