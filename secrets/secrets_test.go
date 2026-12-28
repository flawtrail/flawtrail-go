package secrets

import (
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The cases of Flawtrail's own test (packages/core/test/activity-log.test.ts), so that all tools hide the same.
func TestHideAsFlawtrailDoes(t *testing.T) {
	for _, c := range []struct {
		raw, text string
		found     []string
	}{
		{"curl -H 'Authorization: Bearer abc.def' https://shop.example", "curl -H 'Authorization: Bearer …' https://shop.example", []string{"an Authorization header"}},
		{"curl -u admin:Hunter2 https://shop.example", "curl -u admin:… https://shop.example", []string{"a password"}},
		{"curl https://admin:Hunter2@shop.example/x", "curl https://admin:…@shop.example/x", []string{"a password"}},
		{"curl -b 'sid=9f8e7d; theme=dark' https://shop.example", "curl -b 'sid=…' https://shop.example", []string{"a cookie"}},
		{"nxc smb 10.0.4.0/24 -u svc -p 'Winter2026!' --shares", "nxc smb 10.0.4.0/24 -u svc -p '…' --shares", []string{"a password"}},
		{"nxc smb 10.0.4.5 -u svc -H 31d6cfe0d16ae931b73c59d7e0c089c0", "nxc smb 10.0.4.5 -u svc -H …", []string{"a password hash"}},
		{"mysql -h db.example -u root -pS3cret shop", "mysql -h db.example -u root -p… shop", []string{"a password"}},
		{"secretsdump.py corp/svc:Winter2026@10.0.4.5", "secretsdump.py corp/svc:…@10.0.4.5", []string{"a password"}},
		{"psexec.py -hashes aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 corp/svc@10.0.4.5", "psexec.py -hashes … corp/svc@10.0.4.5", []string{"a password hash"}},
		{"sqlmap -u https://shop.example/?id=1 --password=abc123 --api-key k-123", "sqlmap -u https://shop.example/?id=1 --password=… --api-key …", []string{"a password", "a key"}},
		{"xfreerdp /u:svc /p:Winter2026 /v:10.0.4.5", "xfreerdp /u:svc /p:… /v:10.0.4.5", []string{"a password"}},
		{`{"username":"svc","password":"Winter2026","token":"t-12345"}`, `{"username":"svc","password":"…","token":"…"}`, []string{"a password", "a token"}},
		{`curl -d "{\"user\":\"svc\",\"password\": \"Winter2026\"}" https://shop.example`, `curl -d "{\"user\":\"svc\",\"password\": \"…\"}" https://shop.example`, []string{"a password"}},
		{"export DB_PASSWORD=Winter2026", "export DB_PASSWORD=…", []string{"a password"}},
		{"PGPASSWORD=Winter2026 psql -h db.example shop", "PGPASSWORD=… psql -h db.example shop", []string{"a password"}},
		{"SSHPASS=Winter2026 sshpass -e ssh svc@10.0.4.5", "SSHPASS=… sshpass -e ssh svc@10.0.4.5", []string{"a password"}},
		{`nxc smb 10.0.4.5 --password "a cold winter" --shares`, `nxc smb 10.0.4.5 --password "…" --shares`, []string{"a password"}},
		{`PGPASSWORD='a cold winter' psql --token='x y'`, `PGPASSWORD='…' psql --token='…'`, []string{"a token", "a password"}},
		{"GET /reset?token=8d7f6a&next=/ HTTP/1.1", "GET /reset?token=…&next=/ HTTP/1.1", []string{"a token"}},
		{"id eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl ok", "id … ok", []string{"a token"}},
		{"aws AKIAIOSFODNN7EXAMPLE", "aws …", []string{"a key"}},
		{"Set-Cookie: sid=9f8e7d; Path=/; HttpOnly", "Set-Cookie: sid=…; Path=/; HttpOnly", []string{"a cookie"}},
		{"Cookie: sid=9f8e7d; theme=dark", "Cookie: sid=…", []string{"a cookie"}},
	} {
		text, found := Hide(c.raw)
		if text != c.text || !reflect.DeepEqual(found, c.found) {
			t.Errorf("%s\n got %s %v\nwant %s %v", c.raw, text, found, c.text, c.found)
		}
		// Once taken out, there is nothing left to say.
		if again, found := Hide(text); again != text || found != nil {
			t.Errorf("%s: a second time gives %s %v", c.raw, again, found)
		}
	}
	for _, raw := range []string{
		"nmap -p 80,443 -sV 10.0.4.0/24",
		"nmap -p- 10.0.4.5",
		"nxc smb 10.0.4.5 -p 445",
		"ffuf -w passwords.txt -u https://shop.example/FUZZ",
		"hydra -L users.txt -P passwords.txt ssh://10.0.4.5",
		`curl -H "Authorization: Bearer $TOKEN" https://shop.example`,
		"Authorization: Bearer [removed]",
		"curl -u admin:$PASSWORD https://shop.example",
		"The password policy asks for 8 characters. Password: required",
		"Password:\nWelcome to the server",
		"ssh svc@10.0.4.5",
		"git clone https://git.example/token.git",
		"",
	} {
		if text, found := Hide(raw); text != raw || found != nil {
			t.Errorf("%q isn't a secret, but gives %q %v", raw, text, found)
		}
	}
}

// Where the patterns had to be written another way, because Go's have no look-ahead.
func TestHideWhatFollows(t *testing.T) {
	const h = "31d6cfe0d16ae931b73c59d7e0c089c0"
	for raw, want := range map[string]string{
		"nxc smb a -H " + h + " -H " + h + " -H " + h:       "nxc smb a -H … -H … -H …",
		h + ":" + h + " " + h + ":" + h:                     "… …",
		h + ":" + h + "0":                                   h + ":" + h + "0",
		"ftp://a:b1@x ftp://c:d2@y":                         "ftp://a:…@x ftp://c:…@y",
		"-----BEGIN PRIVATE KEY-----\nabc\n-----END X":      "-----BEGIN PRIVATE KEY-----…\n-----END X",
		"-----BEGIN RSA PRIVATE KEY-----\nabc":              "-----BEGIN RSA PRIVATE KEY-----…\n",
		"set-cookie: a=bcd; b cookie: sid=9f8e7d":           "set-cookie: a=…; b cookie: sid=…",
		"cookie: sid=9f8e7d":                                "cookie: sid=…",
		"-cookie: sid=9f8e7d":                               "-cookie: sid=…",
		"et-cookie: sid=9f8e7d":                             "et-cookie: sid=…",
		"curl -u http://shop.example":                       "curl -u http://shop.example",
		"Authorization: Basic " + strings.Repeat("a", 9000): "Authorization: Basic …",
		"a\u00a0--password\u00a0Winter2026":                 "a\u00a0--password\u00a0…",
	} {
		if got, _ := Hide(raw); got != want {
			t.Errorf("%q\n got %q\nwant %q", raw, got, want)
		}
	}
}

func TestHideTakesNoTime(t *testing.T) {
	started := time.Now()
	for _, s := range []string{strings.Repeat("a", 10_000), strings.Repeat(" ", 10_000), strings.Repeat("-p ", 3000), strings.Repeat("eyJ", 3000), strings.Repeat("://", 3000), strings.Repeat("-----BEGIN PRIVATE KEY-----", 350), strings.Repeat("cookie:", 1400), strings.Repeat("a/b:", 2500)} {
		Hide("nxc " + s)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("it took %s", took)
	}
}

func TestHideArgs(t *testing.T) {
	quote := func(s string) string {
		if strings.ContainsAny(s, " '\"") {
			return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
		return s
	}
	for _, c := range []struct {
		want string
		args []string
	}{
		{"nxc smb 10.0.4.5 -u svc -p … --shares", []string{"nxc", "smb", "10.0.4.5", "-u", "svc", "-p", "my long pass", "--shares"}},
		{"nxc smb 10.0.4.5 -u svc -p … --shares", []string{"nxc", "smb", "10.0.4.5", "-u", "svc", "-p", `it's"mine`, "--shares"}},
		{"curl -u admin:… https://shop.example", []string{"curl", "-u", "admin:two words", "https://shop.example"}},
		{"tool --password=… x", []string{"tool", "--password=two words", "x"}},
		{"tool --password … x", []string{"tool", "--password", "two words", "x"}},
		{"mysql -uroot -p… shop", []string{"mysql", "-uroot", "-ptwo words here", "shop"}},
		{"curl -H 'Authorization: Bearer …' https://shop.example", []string{"curl", "-H", "Authorization: Bearer abc.def", "https://shop.example"}},
		{"curl -H 'Accept: text/html' https://shop.example", []string{"curl", "-H", "Accept: text/html", "https://shop.example"}},
		{"nmap -sV app.example", []string{"nmap", "-sV", "app.example"}},
		{"sh -c 'curl -u a:… x'", []string{"sh", "-c", "curl -u a:Hunter2 x"}},
		{"sh -c 'PASSWORD=… tool x'", []string{"sh", "-c", "PASSWORD=Hunter2 tool x"}},
		{"curl -d user=a&password=… x", []string{"curl", "-d", "user=a&password=two words", "x"}},
	} {
		if got, _ := (&Finder{}).HideArgs(c.args, quote); got != c.want {
			t.Errorf("%q\n got %s\nwant %s", c.args, got, c.want)
		}
	}
}

func TestOwnPatterns(t *testing.T) {
	f, err := ReadPatterns(strings.NewReader("\ufeff# the key of the client\nNORD-\\d+\n\n--pin (\\d{4})\n"))
	if err != nil || f.Count() != 2 {
		t.Fatal(f, err)
	}
	got, found := f.Hide("tool --pin 1234 NORD-77 --password Winter2026")
	if got != "tool --pin … … --password …" || !reflect.DeepEqual(found, []string{"a password", "something your own patterns hide"}) {
		t.Error(got, found)
	}
	if got, _ := (*Finder)(nil).Hide("-p x --password Winter2026"); got != "-p x --password …" {
		t.Error(got)
	}
	for _, bad := range []string{"ok\n(", "a*"} {
		if _, err := ReadPatterns(strings.NewReader(bad)); err == nil || !strings.Contains(err.Error(), "line ") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestWhere(t *testing.T) {
	for _, line := range Where() {
		if !strings.Contains(line, ": ") {
			t.Error(line)
		}
	}
}

func FuzzHide(f *testing.F) {
	f.Add("curl -u admin:hunter2 --password=x https://a:b@app.example")
	f.Fuzz(func(t *testing.T, s string) {
		once, _ := Hide(s)
		if !utf8.ValidString(once) && utf8.ValidString(s) {
			t.Errorf("%q", once)
		}
	})
}
