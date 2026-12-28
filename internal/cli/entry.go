package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/secrets"
)

// An entry for the activity log, made from a command as it was typed.

// wrappers start another command. The value has the flags that take a value of their own.
var wrappers = map[string]string{
	"sudo": "ugpCrtThDR", "doas": "uC", "env": "uCS", "nice": "n", "ionice": "cnp", "nohup": "", "time": "fo", "stdbuf": "ioe", "timeout": "ks", "setsid": "", "unbuffer": "",
	"proxychains": "f", "proxychains4": "f", "proxychains-ng": "f", "torsocks": "aPup", "torify": "", "winpty": "", "caffeinate": "tw", "grc": "ec",
}

// interpreters run a script, which is what the tool is then.
var interpreters = map[string]bool{"python": true, "python2": true, "python3": true, "py": true, "pypy3": true, "ruby": true, "perl": true, "node": true, "deno": true, "bun": true, "php": true, "java": true}

// shells run a script too, or the commands after -c.
var shells = map[string]bool{"bash": true, "sh": true, "zsh": true, "dash": true, "ash": true, "ksh": true, "fish": true, "pwsh": true, "powershell": true, "cmd": true}

// before are words of a shell with a command behind them.
var before = map[string]bool{"do": true, "then": true, "else": true, "elif": true, "if": true, "while": true, "until": true, "{": true, "!": true}

// besides are commands in a line for a shell that nobody would look for in the log: those of the shell, and those that only read what others wrote.
var besides = map[string]bool{
	"done": true, "fi": true, "esac": true, "}": true, "cd": true, "set": true, "export": true, "echo": true, "printf": true, "sleep": true, "true": true, "false": true, "test": true, "[": true, "[[": true, "read": true, "exit": true, "wait": true, "source": true, ".": true,
	"cat": true, "head": true, "tail": true, "grep": true, "sed": true, "awk": true, "sort": true, "uniq": true, "seq": true, "xargs": true, "tee": true, "jq": true, "wc": true, "cut": true, "tr": true, "mkdir": true, "rm": true, "date": true, "type": true, "dir": true,
}

// commandsIn are the simple commands in a line for a shell, without its quotes: two in "a 'b c' | d".
func commandsIn(line string) [][]string {
	var all [][]string
	var words []string
	var word strings.Builder
	var quote rune
	started := false
	endWord := func() {
		if started {
			words = append(words, word.String())
		}
		word.Reset()
		started = false
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 {
			all = append(all, words)
		}
		words = nil
	}
	for _, r := range line {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(r)
		case r == '\'' || r == '"':
			quote, started = r, true
		case r == '\n' || strings.ContainsRune(";|&()`", r):
			endCommand()
		case r == ' ' || r == '\t' || r == '\r' || r == '<' || r == '>':
			endWord()
		default:
			word.WriteRune(r)
			started = true
		}
	}
	endCommand()
	return all
}

// inShell is the first tool in a line for a shell, and all the words of the line. When there is none, the tool is the shell.
func inShell(shell, line string) (string, []string) {
	tool := ""
	var all []string
	for _, words := range commandsIn(line) {
		all = append(all, words...)
		for len(words) > 0 && (before[words[0]] || assignment.MatchString(words[0])) {
			words = words[1:]
		}
		if tool != "" || len(words) == 0 || besides[words[0]] || strings.HasPrefix(words[0], "$") {
			continue
		}
		switch words[0] {
		case "for", "case", "select", "function":
		default:
			tool, _ = toolOf(words)
		}
	}
	return first(tool, shell), all
}

// inCode are the addresses in a program in another language. A name alone could be anything there, such as requests.get.
func inCode(code string) []string {
	return slices.DeleteFunc(strings.FieldsFunc(code, func(r rune) bool { return strings.ContainsRune(" \t\r\n'\"`(),;<>[]{}", r) }), func(w string) bool {
		_, isIP := address(w)
		return !isIP && !withScheme.MatchString(w)
	})
}

func baseName(path string) string {
	name := path[strings.LastIndexAny(path, `/\`)+1:]
	for _, end := range []string{".exe", ".cmd", ".bat", ".com"} {
		if len(name) > len(end) && strings.EqualFold(name[len(name)-len(end):], end) {
			return name[:len(name)-len(end)]
		}
	}
	return name
}

var (
	assignment = regexp.MustCompile(`^[A-Za-z_]\w*=`)
	// shellLine is -c, also with others in front as in -lc, and -Command of PowerShell.
	shellLine = regexp.MustCompile(`^-(?:[a-z]{0,4}c|command)$`)
)

// toolOf is the tool in a command, and the arguments that are its own: nmap in
// "sudo -u root nmap -sV app.example", exploit.py in "python3 exploit.py".
func toolOf(args []string) (string, []string) {
	for len(args) > 0 {
		name := strings.ToLower(baseName(args[0]))
		valued, wraps := wrappers[name]
		if !wraps {
			break
		}
		i := 1
		for ; i < len(args); i++ {
			if a := args[i]; name == "env" && assignment.MatchString(a) {
				continue
			} else if !strings.HasPrefix(a, "-") {
				break
			} else if a == "--" {
				i++
				break
			} else if len(a) == 2 && strings.Contains(valued, a[1:]) {
				i++
			}
		}
		if name == "timeout" {
			i++
		}
		if i >= len(args) {
			break
		}
		args = args[i:]
	}
	name := baseName(args[0])
	shell := shells[strings.ToLower(name)]
	if !shell && !interpreters[strings.ToLower(name)] {
		return name, args[1:]
	}
	for i := 1; i < len(args); i++ {
		a := strings.ToLower(args[i])
		switch {
		case shell && i+1 < len(args) && (shellLine.MatchString(a) || a == "/c" || a == "/k"):
			return inShell(name, strings.Join(args[i+1:], " "))
		case (a == "-m" || a == "-jar" || a == "-file" || a == "-f") && i+1 < len(args):
			return baseName(args[i+1]), args[i+2:]
		case !shell && i+1 < len(args) && (a == "-c" || a == "-e" || a == "-r"):
			return name, append(inCode(args[i+1]), args[i+2:]...)
		case !strings.HasPrefix(a, "-"):
			return baseName(args[i]), args[i+1:]
		}
	}
	return name, args[1:]
}

// notATarget are flags whose value looks like an address and isn't what is tested: files,
// proxies, headers, your own address.
var notATarget = regexp.MustCompile(`^(?:-[ox]|-o[NXGASJ]|-of|-w|-i[LR]|-H|-A|-b|-c|-e|-S|-D|-P|-U|-L|-W|-T|--?(?:out|output|outfile|output-file|output-dir|report|log|log-file|proxy|proxy-url|preproxy|http-proxy|replay-proxy|socks5?|socks5-hostname|proxychains|referer|referrer|header|headers|user-agent|agent|random-agent|cookie|cookies|cookie-jar|interface|source-ip|source|src|spoof|decoys?|exclude|exclude-hosts|excludefile|exclude-file|resolver|resolvers|dns|dns-servers?|nameserver|ns|wordlist|wordlists|word-list|dict|dictionary|templates?|config|config-file|cacert|cert|key|script|scripts|script-args|data|data-raw|data-binary|json|form|user|username|users|password|pass|passwords|userlist|passlist|lhost|callback|interactsh-server|iserver|origin|host-header|vhost|resolve|connect-to|extension|extensions|format|filter|plugin|plugins|module|mode|method|request|level|name|email|mail|tag|tags|tool))$`)

// fileEnds are names that end as a file does, not as a host.
var fileEnds = regexp.MustCompile(`(?i)\.(?:txt|log|json|jsonl|xml|html?|csv|tsv|md|ya?ml|toml|ini|cfg|conf|config|py|rb|pl|sh|ps1|psm1|bat|cmd|exe|dll|js|mjs|ts|php\d?|jsp|aspx?|jar|war|zip|gz|tgz|tar|bz2|xz|7z|rar|png|jpe?g|gif|webp|svg|pdf|docx?|xlsx?|pcap(?:ng)?|cap|pem|crt|cer|der|key|pfx|p12|db|sqlite3?|sql|lst|list|dict|dic|rule|nse|gnmap|nmap|nessus|burp|sarif|bak|tmp|out|bin|elf|so|c|h|cpp|go|rs|java|class|lua|hash|hashes|kdbx)$`)

var (
	withScheme = regexp.MustCompile(`(?i)^([a-z][a-z0-9+.-]*)://([^/?#\s]+)([^?#\s]*)`)
	atHost     = regexp.MustCompile(`^[\w.\\-]+@([^@\s:/]+)(?::.*)?$`)
	dotted     = regexp.MustCompile(`(?i)^(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z](?::\d{1,5})?$`)
	metasploit = regexp.MustCompile(`(?i)^rhosts?=`)
)

// targetsOf are the addresses in the arguments of a tool, where that is clear. exists is
// whether a file has that name.
func targetsOf(args []string, exists func(string) bool) []string {
	var out []string
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	last := ""
	for _, arg := range args {
		flag := last
		last = ""
		if strings.HasPrefix(arg, "-") {
			name, value, ok := strings.Cut(arg, "=")
			if !ok {
				last = arg
				continue
			}
			flag, arg = name, value
		}
		// curl -u and others take a name and a password there, sqlmap -u an address.
		if notATarget.MatchString(flag) || (flag == "-u" && strings.Contains(arg, "@") && !withScheme.MatchString(arg)) {
			continue
		}
		arg = metasploit.ReplaceAllString(arg, "")
		for _, part := range strings.Split(arg, ",") {
			if t, ok := clearTarget(part, exists); ok {
				add(t)
			}
		}
	}
	return out
}

func clearTarget(s string, exists func(string) bool) (string, bool) {
	// The name server of dig, or a file for curl.
	if strings.HasPrefix(s, "@") {
		return "", false
	}
	if m := withScheme.FindStringSubmatch(s); m != nil {
		host := m[2][strings.LastIndex(m[2], "@")+1:]
		if strings.EqualFold(m[1], "file") || host == "" {
			return "", false
		}
		// Without the query, where tokens are.
		return m[1] + "://" + host + strings.TrimRight(m[3], "/"), true
	}
	if m := atHost.FindStringSubmatch(s); m != nil {
		s = m[1]
	}
	if t, ok := readTarget(s); ok && t.host == "" && !strings.ContainsAny(s, `"'()<>`) {
		return s, true
	}
	if !dotted.MatchString(s) || fileEnds.MatchString(s) || exists(s) {
		return "", false
	}
	return s, true
}

// fit writes a list in a field, and says how many there was no room for.
func fit(list []string, most int) string {
	text := strings.Join(list, ", ")
	for n := len(list); units(text) > most && n > 0; {
		n--
		text = fmt.Sprintf("%s and %d more", strings.Join(list[:n], ", "), len(list)-n)
	}
	return text
}

var plainWord = regexp.MustCompile(`^[\w@%+=:,./\\~^*?{}\[\]…-]+$`)

// quote writes an argument as somebody would type it. The shell took the real quotes away.
func quote(s string) string {
	switch {
	case plainWord.MatchString(s):
		return s
	case runtime.GOOS == "windows":
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// cutTo shortens a text to what a field holds, and says so.
func cutTo(s string, most int) string {
	if units(s) <= most {
		return s
	}
	n := 0
	for i, r := range s {
		if n += units(string(r)); n > most-1 {
			return s[:i] + "…"
		}
	}
	return s
}

// lastOf keeps the end of a text, where tools say what they found.
func lastOf(s string, most int) string {
	left := units(s)
	if left <= most {
		return s
	}
	for i, r := range s {
		if left <= most-2 {
			return "…\n" + s[i:]
		}
		left -= units(string(r))
	}
	return ""
}

// entryFlags are what somebody can say about an entry.
type entryFlags struct {
	tool, target, source, account, description, finding string
	tags                                                []string
}

// finder is for the patterns that hide secrets: those built in, and your own.
func (a *app) finder() (*secrets.Finder, error) {
	p, err := a.where()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p.patterns())
	if os.IsNotExist(err) {
		return &secrets.Finder{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	own, err := secrets.ReadPatterns(f)
	if err != nil {
		return nil, fail(exitUsage, "%s: %v. Correct it first: otherwise something you want hidden would be sent", p.patterns(), err)
	}
	return own, nil
}

// clean takes the secrets out of an entry, cuts it to what the server holds, and says what was hidden.
func clean(e *flawtrail.NewLogEntry, f *secrets.Finder) []string {
	var found []string
	for _, field := range []struct {
		text *string
		most int
	}{{&e.Command, flawtrail.MaxLogCommand}, {&e.Description, flawtrail.MaxLogDescription}, {&e.Account, flawtrail.MaxLogAccount}, {&e.Target, flawtrail.MaxLogTarget},
		{&e.Source, flawtrail.MaxLogSource}, {&e.Tool, flawtrail.MaxLogTool}, {&e.Outcome, flawtrail.MaxLogOutcome}} {
		text, what := f.Hide(strings.ToValidUTF8(*field.text, "\ufffd"))
		*field.text = cutTo(strings.TrimSpace(text), field.most)
		found = append(found, what...)
	}
	output, what := f.Hide(e.Output)
	e.Output = lastOf(strings.TrimSpace(output), flawtrail.MaxLogOutput)
	found = append(found, what...)
	slices.Sort(found)
	return slices.Compact(found)
}

// entryOf makes an entry of a command.
func (a *app) entryOf(args []string, flags entryFlags, f *secrets.Finder) (flawtrail.NewLogEntry, []string) {
	command, found := f.HideArgs(args, quote)
	tool, own := toolOf(args)
	e := flawtrail.NewLogEntry{Tool: tool, Command: command, Account: flags.account, Description: flags.description, Tags: flags.tags, Source: a.source(flags.source)}
	e.Target = fit(targetsOf(own, func(s string) bool {
		_, err := os.Stat(a.abs(filepath.FromSlash(s)))
		return err == nil
	}), flawtrail.MaxLogTarget)
	if flags.tool != "" {
		e.Tool = flags.tool
	}
	if flags.target != "" {
		e.Target = flags.target
	}
	for _, w := range clean(&e, f) {
		if !slices.Contains(found, w) {
			found = append(found, w)
		}
	}
	return e, found
}

// source is the address you test from, as you said it.
func (a *app) source(flag string) string {
	if flag != "" {
		return flag
	}
	if v := a.env("FLAWTRAIL_SOURCE"); v != "" {
		return v
	}
	if f, err := a.folder(); err == nil && f != nil {
		return f.Source
	}
	return ""
}

// terminalText is what a terminal showed in the end, as text: a line that was written over
// counts once, and colours are left out.
func terminalText(raw string) string {
	var out strings.Builder
	var line []rune
	at := 0
	newline := func() {
		out.WriteString(strings.TrimRight(string(line), " ") + "\n")
		line, at = line[:0], 0
	}
	put := func(r rune) {
		for len(line) < at {
			line = append(line, ' ')
		}
		if at < len(line) {
			line[at] = r
		} else {
			line = append(line, r)
		}
		at++
	}
	for i := 0; i < len(raw); {
		if m := sequence.FindStringSubmatchIndex(raw[i:]); m != nil {
			if m[4] >= 0 {
				n := 1
				_, _ = fmt.Sscanf(raw[i+m[2]:i+m[3]], "%d", &n)
				switch raw[i+m[4]] {
				case 'C':
					at = min(at+n, 1000)
				case 'D':
					at = max(at-n, 0)
				case 'G':
					at = min(max(n-1, 0), 1000)
				case 'K':
					if raw[i+m[2]:i+m[3]] == "2" {
						line = line[:0]
					} else if at < len(line) {
						line = line[:at]
					}
				case 'H', 'f', 'E', 'B':
					if len(line) > 0 {
						newline()
					}
					at = 0
				}
			}
			i += m[1]
			continue
		}
		r, size := utf8.DecodeRuneInString(raw[i:])
		i += size
		switch {
		case r == '\n':
			newline()
		case r == '\r':
			at = 0
		case r == '\b':
			at = max(at-1, 0)
		case r == '\t':
			put('\t')
		case r < 0x20 || r == 0x7f:
		default:
			put(r)
		}
	}
	if len(line) > 0 {
		newline()
	}
	return strings.TrimRight(out.String(), "\n")
}

// sequence is what a terminal acts on. Its groups are the numbers and the letter of ESC [ … letter.
var sequence = regexp.MustCompile(`^(?:\x1b\[([0-9;:<=>?]*)[ -/]*([@-~])|\x1b[\]PX^_][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[ -/]*[0-~])`)
