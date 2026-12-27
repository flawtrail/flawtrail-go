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
