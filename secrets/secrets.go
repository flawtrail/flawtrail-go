// Package secrets finds passwords, tokens and keys in a command or in what it
// answered, and takes them out.
//
// The patterns are those of Flawtrail itself, so every tool that writes in the
// activity log hides the same. They find what looks like a secret. That nothing
// was found is no promise.
package secrets

import (
	"regexp"
	"strings"
)

// Mark stands where a secret was.
const Mark = "…"

// space is what counts as a space in the patterns of Flawtrail, which are written in JavaScript.
const space = `\s\v\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}`

const (
	names = `(?:pg|ssh)?pass(?:word|wd|phrase)?|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?key(?:[_-]?id)?|secret[_-]?(?:access[_-]?)?key|private[_-]?key|(?:access|refresh|id|auth|bearer|session|csrf|api)[_-]?token|token|session(?:[_-]?id)?|jsessionid|phpsessid|passord`
	value = `[^\s"'&;,<>\\]{3,400}`
)

type pattern struct {
	what string
	// help says in words where it looks.
	help string
	// re has the text before the secret in its first group, the secret in the second, and in the
	// third, if there is one, what has to follow. The first and the third stay.
	re *regexp.Regexp
	// when is whether the whole text is one where this means something.
	when *regexp.Regexp
	// not says of a secret that it is none.
	not func(secret string) bool
	// end is put after the mark.
	end string
	// spaces is whether the secret goes on after a space.
	spaces bool
}

// compile reads a pattern where \s and \S mean what they mean in JavaScript, which knows more spaces than Go.
func compile(s string) *regexp.Regexp {
	var out strings.Builder
	inClass := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && s[i+1] == 's' && inClass:
			out.WriteString(space)
			i++
		case c == '\\' && s[i+1] == 's':
			out.WriteString(`[` + space + `]`)
			i++
		case c == '\\' && s[i+1] == 'S':
			out.WriteString(`[^` + space + `]`)
			i++
		case c == '\\':
			out.WriteString(s[i : i+2])
			i++
		default:
			if c == '[' {
				inClass = true
			} else if c == ']' {
				inClass = false
			}
			out.WriteByte(c)
		}
	}
	return regexp.MustCompile(out.String())
}

// already is a secret that was taken out before, or a place where one goes: …, ***, $TOKEN, {token}, <token>, FUZZ, ^PASS^, REDACTED, [removed].
var already = regexp.MustCompile(`(?i)^(?:…|\.{3}|\*+|x{3,}|\$.*|%\w+%|\{.*|<.*|\^\w+\^|FUZZ\w*|\[?(?:redacted|removed)\]?|true|false|null|none|undefined|required|optional|yes|no|on|off)$`)

// logsIn are the tools where -p takes a password. For most others it is a port.
var logsIn = compile(`(?i)(?:^|[\s/\\|;&(])(?:nxc|netexec|crackmapexec|cme|evil-winrm|smbmap|sshpass|mysql|mysqldump|mongo|mongosh|certipy(?:-ad)?|bloodhound(?:-python|\.py)?|bloodyad|kerbrute|wfuzz|medusa|ncrack|hydra|xfreerdp|wmiexec|psql)(?:\.py|\.exe)?\s`)

var patterns = []pattern{
	{what: "a private key", spaces: true, help: "what is between BEGIN and END PRIVATE KEY", end: "\n", re: compile(`(-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----)((?s:.)+?)(-----END|$)`)},
	{what: "an Authorization header", spaces: true, help: "Authorization: and Proxy-Authorization:, after Bearer, Basic and the like", re: compile(`(?i)(\b(?:proxy-)?authorization\s{0,5}[:=]\s{0,5}["']?(?:(?:bearer|basic|digest|negotiate|ntlm|token|apikey)\s{1,5})?)([^\s"'\r\n][^"'\r\n]{2,})`)},
	// The name and flags of a cookie that is set can be the finding.
	{what: "a cookie", help: "the value in Set-Cookie:", spaces: true, re: compile(`(?i)(\bset-cookie\s{0,5}:\s{0,5}[^=\s;"']{1,100}=)([^;"'\r\n]{3,})`)},
	{what: "a cookie", help: "the values in Cookie:", spaces: true, re: compile(`(?i)((?:^|[^-]|(?:^|[^t])-|(?:^|[^e])t-|(?:^|[^s])et-)\bcookie\s{0,5}:\s{0,5}[^=\s;"']{1,100}=)([^"'\r\n]{3,})`)},
	{what: "a cookie", help: "-b name=… and --cookie name=…", spaces: true, re: compile(`((?:^|\s)(?:-b|--cookie)(?:=|\s{1,5})["'][^=\s;"']{1,100}=)([^"'\r\n]{3,})`)},
	{what: "a cookie", help: "", re: compile(`((?:^|\s)(?:-b|--cookie)(?:=|\s{1,5})[^=\s;"']{1,100}=)([^"'\s]{3,})`)},
	{what: "a key", help: "X-Api-Key:, X-Auth-Token:, X-Access-Token:, X-CSRF-Token: and X-Amz-Security-Token:", re: compile(`(?i)(\b(?:x-)?(?:api-key|auth-token|access-token|csrf-token|xsrf-token|amz-security-token)\s{0,5}:\s{0,5})([^\s"'\r\n]{3,1000})`)},
	{what: "a password", help: "scheme://name:…@host", re: compile(`(?i)(\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@"']{1,100}:)([^\s/@"']{1,200})(@)`)},
	{what: "a token", help: "a JSON web token, eyJ…", re: compile(`(\b)(eyJ[\w-]{5,}\.[\w-]{5,}(?:\.[\w-]*)?)`)},
	{what: "a key", help: "keys of AWS, GitHub, GitLab, Slack, Google, OpenAI, Stripe, npm and Flawtrail, by how they begin", re: compile(`(\b)((?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_\w{20,255}|github_pat_\w{20,255}|glpat-[\w-]{20,100}|xox[abeoprs]-[\w-]{10,250}|AIza[\w-]{35}|sk[-_](?:live_|test_)?[\w-]{20,200}|(?:mca|mcr|mcc)_[\w-]{20,100}|npm_\w{30,60})`)},
	{what: "a password hash", help: "LM and NT hashes, 32:32 hexadecimal digits", re: compile(`(?i)(\b)([0-9a-f]{32}:[0-9a-f]{32})([^0-9a-f]|$)`)},
	{what: "a password hash", help: "$krb5tgs$…, $2b$…, $6$… and other crypt hashes", re: compile(`(\$(?:krb5(?:tgs|asrep|pa)|2[aby]|6|5|1|y|argon2\w{0,2}|NT)\$)([\w$*./@+=:,-]{8,})`)},
	{what: "a password hash", help: "-H and 32 hexadecimal digits", re: compile(`(?i)((?:^|\s)-H\s{0,5}["']?)(:?[0-9a-f]{32})([^0-9a-f]|$)`)},
	// In quotes one can have spaces. A sentence in JSON is none.
	{what: "a password", spaces: true, re: compile(`(?i)((?:^|\s)--?(?:[\w-]{1,30}-)?(?:pass(?:word|wd|phrase)?|pwd|secret|token|hashes)(?:=|\s{1,5})")([^"\r\n]{3,400})(")`)},
	{what: "a password", spaces: true, re: compile(`(?i)((?:^|[^\w-]|_)(?:` + names + `)=")([^"\r\n]{3,400})(")`)},
	{what: "a password", spaces: true, re: compile(`(?i)((?:^|\s)--?(?:[\w-]{1,30}-)?(?:pass(?:word|wd|phrase)?|pwd|secret|token|hashes)(?:=|\s{1,5})')([^'\r\n]{3,400})(')`)},
	{what: "a password", spaces: true, re: compile(`(?i)((?:^|[^\w-]|_)(?:` + names + `)=')([^'\r\n]{3,400})(')`)},
	{what: "a password", help: "--password, --passwd, --secret, --token, --api-key, --hashes and longer names that end so", re: compile(`(?i)((?:^|\s)--?(?:[\w-]{1,30}-)?(?:pass(?:word|wd|phrase)?|pwd|secret|token|api-?key|hashes)(?:=|\s{1,5})["']?)(` + value + `)`)},
	{what: "a password", help: "/p:… and /password:…", re: compile(`(?i)((?:^|\s)/p(?:ass(?:word)?)?:["']?)([^\s"']{1,200})`)},
	{what: "a password", help: "-u name:… and --user name:…", not: func(s string) bool { return strings.HasPrefix(s, "//") }, re: compile(`((?:^|\s)(?:-u|--user|--proxy-user)(?:=|\s{0,5})["']?[^\s:"']{1,100}:)([^\s"']{1,200})`)},
	{what: "a password", help: "-p … with tools where that is a password: NetExec, evil-winrm, smbmap, sshpass, MySQL, MongoDB, psql, Certipy, BloodHound, bloodyAD, Kerbrute, wfuzz, Medusa, Ncrack, Hydra, xfreerdp, wmiexec", when: logsIn, re: compile(`((?:^|\s)-p\s{0,5}["']?)([^\s"']{3,200})`)},
	{what: "a password", help: "domain/name:…@host, as Impacket has it", re: compile(`((?:^|\s)["']?[\w.-]{1,100}/[\w.$-]{1,100}:)([^\s@"']{1,200})(@)`)},
	{what: "a password", help: `password=…, "token": "…" and the like: pass, pwd, secret, API key, access key, private key, token, session`, re: compile(`(?i)((?:^|[^\w-]|_)(?:` + names + `)(?:\\?["'])?[ \t]{0,3}(?:=|:)[ \t]{0,3}(?:\\?["'])?)(` + value + `)`)},
}

var (
	tokenNames = regexp.MustCompile(`(?i)token|session|sessid|key|csrf`)
	keyName    = regexp.MustCompile(`(?i)key`)
	scheme     = regexp.MustCompile(`(?i)^(?:bearer|basic|digest|negotiate|ntlm|token|apikey)[` + space + `]+`)
	ports      = regexp.MustCompile(`^[\d,-]+$`)
	aSpace     = regexp.MustCompile(`[` + space + `]`)
)

// Hide returns the text with [Mark] where a password, a token or a key was, and what
// was found in words, each once: "a password", "a cookie".
func Hide(text string) (string, []string) {
	return hide(text, func(pattern) bool { return true })
}

func hide(raw string, use func(pattern) bool) (string, []string) {
	text := raw
	var found []string
	for _, p := range patterns {
		if !use(p) || (p.when != nil && !p.when.MatchString(raw)) {
			continue
		}
		// What has to follow a secret can also be the beginning of the next one, so look again.
		for again := true; again; {
			text, again = p.replace(text, &found)
		}
	}
	return text, found
}

func (p pattern) replace(text string, found *[]string) (string, bool) {
	var out strings.Builder
	last := 0
	for _, m := range p.re.FindAllStringSubmatchIndex(text, -1) {
		before, secret := text[m[2]:m[3]], text[m[4]:m[5]]
		bare := scheme.ReplaceAllString(strings.TrimFunc(secret, isSpace), "")
		// Ports after -p, for a tool that takes both.
		if already.MatchString(bare) || strings.HasPrefix(bare, Mark) || (p.when != nil && ports.MatchString(bare)) || (p.not != nil && p.not(secret)) {
			continue
		}
		what := p.what
		if what == "a password" && tokenNames.MatchString(before) {
			what = "a token"
			if keyName.MatchString(before) {
				what = "a key"
			}
		}
		*found = with(*found, what)
		out.WriteString(text[last:m[3]])
		out.WriteString(Mark + p.end)
		last = m[5]
	}
	if last == 0 {
		return text, false
	}
	out.WriteString(text[last:])
	return out.String(), p.re.NumSubexp() == 3
}

func isSpace(r rune) bool { return aSpace.MatchString(string(r)) }

func with(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// Where says in words where [Hide] looks, one line for each kind of secret and place.
func Where() []string {
	var out []string
	for _, p := range patterns {
		if p.help != "" {
			out = append(out, strings.ToUpper(p.what[:1])+p.what[1:]+": "+p.help)
		}
	}
	return out
}
