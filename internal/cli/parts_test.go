package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/secrets"
)

func TestToolAndTargets(t *testing.T) {
	exists := func(s string) bool { return s == "hosts.example" }
	for command, want := range map[string]string{
		"nmap -sV app.example": "nmap: app.example",
		"nmap -oA out.example -iL hosts.example 10.0.4.0/24 10.0.4.1-20":     "nmap: 10.0.4.0/24, 10.0.4.1-20",
		"sudo -u root nmap -p 80,443 app.example,b.example":                  "nmap: app.example, b.example",
		"/usr/bin/curl -x http://127.0.0.1:8080 https://u:p@app.example/a?t": "curl: https://app.example/a",
		"curl -u admin@corp.example:x https://app.example/":                  "curl: https://app.example",
		"proxychains4 -q python3 exploit.py --url=https://app.example -o x":  "exploit.py: https://app.example",
		"python3 -m http.server 8000":                                        "http.server: ",
		"env A=b timeout 5 ssh -p 22 root@10.0.4.12":                         "ssh: 10.0.4.12",
		"ffuf -w words.txt -u https://app.example/FUZZ":                      "ffuf: https://app.example/FUZZ",
		"hydra -L users.txt -P pass.txt ssh://10.0.4.12":                     "hydra: ssh://10.0.4.12",
		"nuclei -l list.txt -o found.json":                                   "nuclei: ",
		`C:\tools\Nmap.EXE app.example`:                                      "Nmap: app.example",
		"msfvenom LHOST=10.0.0.5 RHOSTS=10.0.4.9":                            "msfvenom: 10.0.4.9",
		"dig @10.0.0.53 app.example":                                         "dig: app.example",
		"nc 2001:db8::1 443":                                                 "nc: 2001:db8::1",
		"cat notes.txt":                                                      "cat: ",
		"java -jar tool.jar https://app.example":                             "tool.jar: https://app.example",
		"sudo -l":                                                            "sudo: ",
	} {
		tool, args := toolOf(strings.Fields(command))
		if got := tool + ": " + strings.Join(targetsOf(args, exists), ", "); got != want {
			t.Errorf("%s\n got %s\nwant %s", command, got, want)
		}
	}
	// What stands in quotes is one argument.
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"sh", "-c", `for h in a.example b.example; do nc -zv $h 443; done`}, "nc: a.example, b.example"},
		{[]string{"bash", "-lc", `set -e; cd /tmp && TOKEN=x sudo -u root curl -s 'https://app.example/a?b=c&d' | jq . > out.json`}, "curl: https://app.example/a"},
		{[]string{"sh", "-c", `echo "$(cat words.txt)" | grep x`}, "sh: "},
		{[]string{"sh", "-c", `if curl -fs https://app.example; then nmap 10.0.4.12; fi`}, "curl: https://app.example, 10.0.4.12"},
		{[]string{"sh", "-e", "check.sh", "app.example"}, "check.sh: app.example"},
		{[]string{"cmd", "/c", "type x.txt | nslookup app.example"}, "nslookup: app.example"},
		{[]string{"cmd.exe", "/C", "curl https://app.example"}, "curl: https://app.example"},
		{[]string{"powershell", "-NoProfile", "-Command", "Invoke-WebRequest", "https://app.example/x"}, "Invoke-WebRequest: https://app.example/x"},
		{[]string{"python3", "-c", `import requests; print(requests.get("https://app.example/orders/7", timeout=5).text)`}, "python3: https://app.example/orders/7"},
		{[]string{"node", "-e", "fetch(`https://app.example/x`)"}, "node: https://app.example/x"},
		{[]string{"python3", "-c"}, "python3: "},
		{[]string{"sh", "-c"}, "sh: "},
		{[]string{"sh"}, "sh: "},
	} {
		tool, args := toolOf(c.args)
		if got := tool + ": " + strings.Join(targetsOf(args, exists), ", "); got != c.want {
			t.Errorf("%q\n got %s\nwant %s", c.args, got, c.want)
		}
	}
	if got := fit([]string{"aaaa", "bbbb", "cccc"}, 16); got != "aaaa, bbbb, cccc" {
		t.Error(got)
	}
	if got := fit([]string{"aaaa", "bbbb", "cccc", "dddd"}, 21); got != "aaaa and 3 more" && got != "aaaa, bbbb and 2 more" {
		t.Error(got)
	}
}

// The cases of packages/core/test for addresses in Flawtrail.
func TestAddresses(t *testing.T) {
	for _, c := range []struct {
		field, asked string
		want         bool
	}{
		{"10.20.3.0/24", "10.20.3.14", true},
		{"10.20.3.14", "10.20.0.0/16", true},
		{"10.20.4.0/24", "10.20.3.14", false},
		{"10.0.4.1-20", "10.0.4.12", true},
		{"10.0.4.1-10.0.4.20", "10.0.4.21", false},
		{"https://shop.example/login, 10.0.4.0/24", "shop.example", true},
		{"https://shop.example:8443/login", "SHOP.example.", true},
		{"*.shop.example", "api.shop.example", true},
		{"api.shop.example", "*.shop.example", true},
		{"notshop.example", "*.shop.example", false},
		{"shop.example", "api.shop.example", false},
		{"[2001:db8::1]:443", "2001:db8::/32", true},
		{"::ffff:192.0.2.1", "192.0.2.1", true},
		{"admin@10.0.4.12:22", "10.0.4.12", true},
		{"http://10.0.4.12/24", "10.0.4.13", false},
		{"DC01", "dc01", true},
		{"999.1.1.1", "999.1.1.1", false},
	} {
		if got := isAbout(c.field, targetsIn(c.asked)); got != c.want {
			t.Errorf("%s about %s: %v", c.field, c.asked, got)
		}
	}
}

func TestReadTime(t *testing.T) {
	oslo, err := time.LoadLocation("Europe/Oslo")
	if err != nil {
		t.Skip(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]string{
		"2027-02-09 14:05":          "2027-02-09T13:05:00Z",
		"2027-07-09T14:05:30":       "2027-07-09T12:05:30Z",
		"2027-02-09T14:05:00Z":      "2027-02-09T14:05:00Z",
		"2027-02-09 14:05:00+05:30": "2027-02-09T08:35:00Z",
		"2027-02-09":                "2027-02-08T23:00:00Z",
		"9:30":                      "2026-12-04T08:30:00Z",
		"2h":                        "2026-12-04T10:00:00Z",
		"3d ago":                    "2026-12-01T12:00:00Z",
		// The clocks are set back at three: this is the first of the two.
		"2026-10-25 02:30": "2026-10-25T00:30:00Z",
	} {
		got, err := readTime(in, oslo, now)
		if err != nil || got.at.UTC().Format(time.RFC3339) != want {
			t.Errorf("%s: %v %v", in, got.at.UTC(), err)
		}
		if again := !got.again.IsZero(); again != (in == "2026-10-25 02:30") {
			t.Error(in, got.again)
		}
	}
	for _, in := range []string{"", "noon", "2027-02-30 10:00", "2027-02-09 25:00", "2027-03-28 02:30", "09/02/2027"} {
		if got, err := readTime(in, oslo, now); err == nil {
			t.Error(in, got)
		}
	}
}

func TestTerminalText(t *testing.T) {
	for in, want := range map[string]string{
		"a\r\nb\r\n":                              "a\nb",
		"\x1b[31mred\x1b[0m \x1b]0;title\x07x":    "red x",
		"10%\r50%\r100%\ndone":                    "100%\ndone",
		"abcdef\rxy":                              "xycdef",
		"abcdef\r\x1b[Kxy":                        "xy",
		"ab\b\bc":                                 "cb",
		"\x1b[?25l\x1b[2J\x1b[Hone\x1b[5;1Htwo":   "one\ntwo",
		"a\x1b[3Cb":                               "a   b",
		"\x1b]8;;https://x\x1b\\link\x1b]8;;\x07": "link",
	} {
		if got := terminalText(in); got != want {
			t.Errorf("%q: %q, not %q", in, got, want)
		}
	}
}

func TestClean(t *testing.T) {
	own, err := secrets.ReadPatterns(strings.NewReader(`kp_\w+`))
	if err != nil {
		t.Fatal(err)
	}
	e := flawtrail.NewLogEntry{Command: "x kp_abc", Output: strings.Repeat("æ🙂\n", 5000) + "token=abcdef", Tool: strings.Repeat("🙂", 100)}
	found := clean(&e, own)
	if e.Command != "x …" || units(e.Output) > 10_000 || !strings.HasPrefix(e.Output, "…\n") || !strings.HasSuffix(e.Output, "token=…") || units(e.Tool) > 100 || len(found) != 2 {
		t.Error(e.Command, units(e.Output), units(e.Tool), found)
	}
}

func TestSentence(t *testing.T) {
	for in, want := range map[string]string{
		"flawtrail: there is nothing": "There is nothing.",
		"https://x can't":             "https://x can't.",
		"Done.":                       "Done.",
		"see flawtrail x --help":      "See flawtrail x --help",
	} {
		if got := sentence(in); got != want {
			t.Error(got)
		}
	}
}

func FuzzFindingFile(f *testing.F) {
	f.Add("---\ntitle: \"x\" # y\naffected:\n  - a\n---\n## Evidence\n### b\n```http\nGET /\n```\nResponse:\n```\n200\n```\n![c](d.png)")
	f.Fuzz(func(t *testing.T, s string) { readFindingFile(s, t.TempDir()) })
}

func TestScopeAnswers(t *testing.T) {
	list := func(values ...string) []flawtrail.ScopeItem {
		out := make([]flawtrail.ScopeItem, len(values))
		for i, v := range values {
			out[i].Value = v
		}
		return out
	}
	s := scopeText{
		In:  list("https://api.example.com", "http://localhost:4517", "*.shop.example", "10.0.4.0/24", "com.example.app", "https://portal.example.com/v2", "db01", "The warehouse in Oslo"),
		Out: list("http://localhost:4517/billing", "admin.shop.example", "10.0.4.12", "https://pay-*.shop.example", "mail.example.com:25", "Anything after 22:00"),
	}
	for asked, want := range map[string]string{
		"https://api.example.com":              "in",
		"https://API.example.com/v1/orders?x=": "in",
		"http://api.example.com/":              "in",
		"api.example.com":                      "in",
		"api.example.com:443":                  "in",
		"api.example.com:8443":                 "unlisted, near https://api.example.com",
		"ssh://api.example.com":                "unlisted, near https://api.example.com",
		"v2.api.example.com":                   "unlisted, near https://api.example.com",
		"example.com":                          "unlisted",
		"api.example.com.evil.example":         "unlisted",
		"http://localhost:4517/orders":         "in",
		"http://localhost:4517":                "in, except http://localhost:4517/billing",
		"http://localhost:4517/billing":        "out",
		"http://localhost:4517/billing/7?a=b":  "out",
		"http://localhost:4517/x/../billing":   "out",
		"http://localhost:4517/%62illing":      "out",
		"http://localhost:4517/billings":       "in",
		"http://localhost:9000":                "unlisted, near http://localhost:4517",
		"localhost":                            "unlisted, near http://localhost:4517, except http://localhost:4517/billing",
		"a.b.shop.example":                     "in",
		"shop.example":                         "unlisted, near *.shop.example",
		"admin.shop.example:8080":              "out",
		"https://pay-eu.shop.example/x":        "out",
		"*.shop.example":                       "in, except admin.shop.example, except https://pay-*.shop.example",
		"10.0.4.7":                             "in",
		"10.0.4.12":                            "out",
		"10.0.4.0/25":                          "in, except 10.0.4.12",
		"10.0.4.0/23":                          "unlisted, near 10.0.4.0/24, except 10.0.4.12",
		"10.0.4.10-14":                         "in, except 10.0.4.12",
		"com.example.app":                      "in",
		"https://portal.example.com/v2/x":      "in",
		"https://portal.example.com/v1":        "unlisted, near https://portal.example.com/v2",
		"DB01":                                 "in",
		"the warehouse in oslo":                "in",
		"The warehouse in Bergen":              "unlisted",
		"mail.example.com":                     "unlisted, except mail.example.com:25",
	} {
		got := s.about(asked)
		text := got.Answer
		if got.Answer != outOfScope {
			for _, i := range got.Near {
				text += ", near " + i.Value
			}
			for _, i := range got.Except {
				text += ", except " + i.Value
			}
		}
		if text != want {
			t.Errorf("%s\n got %s\nwant %s", asked, text, want)
		}
	}
	if left := s.notCompared(); len(left) != 1 || left[0].Value != "Anything after 22:00" {
		t.Error(left)
	}
	if got := s.about("http://localhost:4517/billing"); len(got.Near) != 0 {
		t.Errorf("%+v", got)
	}
	// On both lists: out counts, and it says so.
	both := scopeText{In: list("api.example.com"), Out: list("*.example.com")}.about("api.example.com")
	if both.Answer != outOfScope || len(both.Near) != 1 {
		t.Errorf("%+v", both)
	}
}

func FuzzScope(f *testing.F) {
	f.Add("https://*.example.com:8443/a/*", "10.0.4.1-20")
	f.Fuzz(func(t *testing.T, item, asked string) {
		s := scopeText{In: []flawtrail.ScopeItem{{Value: item}}, Out: []flawtrail.ScopeItem{{Value: item}}}
		if got := s.about(item).Answer; got != outOfScope {
			t.Errorf("%q isn't what it is itself: %s", item, got)
		}
		s.about(asked)
	})
}
