package cli

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/flawtrail/flawtrail-go/internal/fake"
)

const kelpieJSON = "{\n  \"name\": \"Kelpie Pay\",\n  \"values\": { \"colors\": { \"primary\": \"#1f5a6e\" } },\n  \"assets\": [{ \"id\": \"body\", \"file\": \"assets/body.woff2\" }]\n}\n"

// withTheme is somebody who is signed in to a Flawtrail that has a theme.
func withTheme(t *testing.T) *person {
	t.Helper()
	p := somebody(t)
	p.s.AddTheme(fake.Theme{ID: "cmkelpie", Name: "Kelpie Pay", Published: true, Files: map[string]string{
		"theme.json": kelpieJSON, "styles.css": ".cover { color: red }\n", "templates/cover.vue": "<report-page kind=\"cover\" />\n", "assets/body.woff2": "wOF2 a font",
	}})
	p.ok("login", p.s.URL)
	return p
}

func (p *person) read(name string) string {
	p.t.Helper()
	b, err := os.ReadFile(filepath.Join(p.dir, name))
	if err != nil {
		return ""
	}
	return string(b)
}

// sentThemes are the files of the last call that changed a theme, and all of it.
func (p *person) sentThemes(method, path string) (files, all map[string]any) {
	p.t.Helper()
	calls := p.s.Calls(method, path)
	if len(calls) == 0 {
		p.t.Fatalf("no %s %s", method, path)
	}
	if err := json.Unmarshal(calls[len(calls)-1].Body, &all); err != nil {
		p.t.Fatal(err)
	}
	files, _ = all["files"].(map[string]any)
	return files, all
}

func TestThemeList(t *testing.T) {
	p := somebody(t)
	p.ok("login", p.s.URL)
	has(t, p.ok("theme", "list"), "There are no report themes yet.")
	p.s.AddTheme(fake.Theme{ID: "cmkelpie", Name: "Kelpie Pay", Published: true, Unpublished: true})
	p.s.AddTheme(fake.Theme{ID: "cmmossgate", Name: "Mossgate"})
	has(t, p.ok("theme", "list"), "Kelpie Pay", "unpublished changes", "not published", "cmmossgate")
	var list []map[string]any
	if err := json.Unmarshal([]byte(p.ok("theme", "list", "--json")), &list); err != nil || len(list) != 2 {
		t.Errorf("%v, %v", list, err)
	}
	has(t, p.ok("status"), "Make and edit report themes")
}

func TestThemeWithoutThePermission(t *testing.T) {
	p := withTheme(t)
	p.s.Change(func() {
		p.s.Before = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasPrefix(r.URL.Path, "/api/v1/themes") {
				fake.No(w, 403, "This API key can't make or edit report themes.")
				return true
			}
			return false
		}
	})
	p.no(exitNotAllowed, "can't make or edit report themes", "theme", "pull", "Kelpie Pay")
	if entries, _ := os.ReadDir(p.dir); len(entries) > 0 {
		t.Errorf("%v was left behind", entries)
	}
}

func TestThemePullAndPush(t *testing.T) {
	p := withTheme(t)
	has(t, p.ok("theme", "pull", "kelpie pay"), "Kelpie Pay is in kelpie-pay: 4 files written.")
	if got := p.read("kelpie-pay/assets/body.woff2"); got != "wOF2 a font" {
		t.Errorf("the font says %q", got)
	}
	if got := p.read("kelpie-pay/theme.json"); got != kelpieJSON {
		t.Errorf("theme.json says %q", got)
	}
	has(t, p.ok("theme", "push", "kelpie-pay"), "Kelpie Pay has it all already.")
	files, all := p.sentThemes("PATCH", "/api/v1/themes/cmkelpie")
	if files["assets/body.woff2"] != nil || files["styles.css"] == nil || all["replace"] != true || all["revision"] != "cmkelpie-r0" {
		t.Errorf("sent %v", all)
	}

	p.write("kelpie-pay/styles.css", ".cover { color: blue }\n")
	p.write("kelpie-pay/assets/body.woff2", "wOF2 another font")
	p.write("kelpie-pay/README.md", "Only for us.")
	p.write("kelpie-pay/.git/config", "secret")
	if err := os.Remove(filepath.Join(p.dir, "kelpie-pay", "templates", "cover.vue")); err != nil {
		t.Fatal(err)
	}
	has(t, p.ok("theme", "push", "kelpie-pay"), "as a draft: assets/body.woff2, styles.css and templates/cover.vue.", "A person publishes it: https://pentest.example.com/settings/themes/cmkelpie")
	files, _ = p.sentThemes("PATCH", "/api/v1/themes/cmkelpie")
	if files["assets/body.woff2"] != base64.StdEncoding.EncodeToString([]byte("wOF2 another font")) || files["README.md"] != nil || len(files) != 3 {
		t.Errorf("sent %v", files)
	}
	if now := p.s.Theme("Kelpie Pay").Files; now["styles.css"] != ".cover { color: blue }\n" || now["templates/cover.vue"] != "" || len(now) != 3 {
		t.Errorf("there it is %v", now)
	}

	// Somebody changes it there, and the folder follows.
	p.s.EditTheme("cmkelpie", "styles.css", ".cover { color: green }\n")
	p.s.EditTheme("cmkelpie", "templates/toc.vue", "<report-toc />\n")
	inside := &person{t: t, s: p.s, home: p.home, dir: filepath.Join(p.dir, "kelpie-pay"), vars: p.vars, now: p.now}
	has(t, inside.ok("theme", "pull"), "Kelpie Pay is in this folder: 2 files written.")
	if inside.read("styles.css") != ".cover { color: green }\n" || inside.read("README.md") == "" {
		t.Error("the folder isn't what it is there")
	}
	has(t, inside.ok("theme", "pull"), "Nothing is new there.")
	p.s.EditTheme("cmkelpie", "templates/toc.vue", "")
	// Git on Windows can have written the lines in its own way.
	inside.write("styles.css", strings.ReplaceAll(inside.read("styles.css"), "\n", "\r\n"))
	has(t, inside.ok("theme", "pull"), "0 files written, 1 removed.")
	if inside.read("templates/toc.vue") != "" {
		t.Error("a file that is gone there is still here")
	}
	// What was pulled is remembered beside the theme, and never sent.
	if strings.Contains(inside.read(".flawtrail-theme"), "mca_") || !strings.Contains(inside.read(".flawtrail-theme"), "cmkelpie") {
		t.Errorf("the folder remembers %s", inside.read(".flawtrail-theme"))
	}
}

func TestThemeNobodyLosesTheirWork(t *testing.T) {
	p := withTheme(t)
	p.ok("theme", "pull", "Kelpie Pay", "k")
	p.write("k/styles.css", "/* mine */\n")
	p.s.EditTheme("cmkelpie", "styles.css", "/* theirs */\n")

	p.no(exitLater, "Somebody changed styles.css there since you pulled it, so nothing was sent", "theme", "push", "k")
	if p.s.Theme("Kelpie Pay").Files["styles.css"] != "/* theirs */\n" {
		t.Error("their work is gone")
	}
	p.no(exitLater, "You changed styles.css, and pulling would write over that", "theme", "pull", "Kelpie Pay", "k")
	if p.read("k/styles.css") != "/* mine */\n" {
		t.Error("my work is gone")
	}
	// A theme that this folder doesn't know, with a draft that somebody works on.
	p.write("other/theme.json", `{"name": "Kelpie Pay"}`)
	p.no(exitLater, "has changes there that nobody published yet", "theme", "push", "other", "--theme", "kelpie pay")
	p.no(exitLater, "There is a theme with that name already", "theme", "push", "other")

	has(t, p.ok("theme", "push", "k", "--force"), "Sent to Kelpie Pay")
	if p.s.Theme("Kelpie Pay").Files["styles.css"] != "/* mine */\n" {
		t.Error("--force didn't write")
	}
	p.write("k/styles.css", "/* more */\n")
	p.s.EditTheme("cmkelpie", "styles.css", "/* theirs again */\n")
	p.ok("theme", "pull", "Kelpie Pay", "k", "--force")
	if p.read("k/styles.css") != "/* theirs again */\n" {
		t.Error("--force didn't pull")
	}

	p.write("full/notes.txt", "Something else entirely.")
	p.no(exitWrong, "There is something in full already", "theme", "pull", "Kelpie Pay", "full")
	p.s.AddTheme(fake.Theme{ID: "cmmossgate", Name: "Mossgate", Files: map[string]string{"theme.json": `{"name": "Mossgate"}`}})
	p.no(exitWrong, "There is another theme in k: Kelpie Pay", "theme", "pull", "Mossgate", "k")
}

func TestThemePushMakesOne(t *testing.T) {
	p := withTheme(t)
	p.write("mossgate/theme.json", `{"name": "Mossgate"}`)
	has(t, p.ok("theme", "push", "mossgate"), "Mossgate is there as a draft. A person publishes it: https://")
	p.write("mossgate/styles.css", "p { color: red }\n")
	has(t, p.ok("theme", "push", "mossgate"), "Sent to Mossgate, as a draft: styles.css.")
	if n := len(p.s.Calls("POST", "/api/v1/themes")); n != 1 {
		t.Errorf("made %d themes", n)
	}
	// What is wrong comes with the file, the line and the column, for editors.
	p.write("mossgate/templates/cover.vue", "<report-page>\n  <broken />\n</report-page>\n")
	code, out, _ := p.run("theme", "push", "mossgate")
	has(t, out, "nobody can publish it before it does:\ntemplates/cover.vue:2:3: There is no component called broken.")
	if code != exitWrong || p.s.Theme("Mossgate").Files["templates/cover.vue"] == "" {
		t.Errorf("ended with %d, or it wasn't saved", code)
	}
	p.write("mossgate/theme.json", `{"name": "Mossgate, dark"}`)
	has(t, p.ok("theme", "check", "mossgate", "--help"), "keeps nothing")
	p.no(exitWrong, "Mossgate, dark is there as a draft", "theme", "push", "mossgate", "--new")
}

func TestThemeCheck(t *testing.T) {
	p := withTheme(t)
	p.no(exitUsage, "There is no theme.json in", "theme", "check")
	p.write("mossgate/theme.json", `{"name": "Mossgate"}`)
	has(t, p.ok("theme", "check", "mossgate"), "It works.")
	p.write("mossgate/templates/cover.vue", "<broken />\n")
	p.no(exitWrong, "templates/cover.vue:1:1: There is no component called broken.\n", "theme", "check", "mossgate")
	code, out, _ := p.run("theme", "check", "mossgate", "--json")
	var checked struct {
		Works  bool
		Issues []struct{ Line int }
	}
	if err := json.Unmarshal([]byte(out), &checked); err != nil || code != exitWrong || checked.Works || len(checked.Issues) != 1 || checked.Issues[0].Line != 1 {
		t.Errorf("%d %s %v", code, out, err)
	}
	p.write("mossgate/theme.json", "{\n  name\n}")
	p.no(exitWrong, "theme.json:2:1: This isn't JSON.\nsettings.json: It can't be read either.", "theme", "check", "mossgate")
	if len(p.s.Calls("PATCH", "/api/v1/themes"))+len(p.s.Calls("POST", "/api/v1/themes/check")) != len(p.s.Calls("POST", "/api/v1/themes")) {
		t.Error("checking changed something")
	}
}

func TestThemeSendsNothingElse(t *testing.T) {
	p := withTheme(t)
	p.write("theme.json", `{"name": "Mossgate"}`)
	p.write("customers.xlsx", "secret")
	p.no(exitWrong, "customers.xlsx isn't a file a theme has. Nothing was sent.", "theme", "push")
	if err := os.Rename(filepath.Join(p.dir, "customers.xlsx"), filepath.Join(p.dir, ".customers.xlsx")); err != nil {
		t.Fatal(err)
	}
	p.write("templates/Cover.vue", "<p />")
	p.no(exitWrong, "Names are in small letters", "theme", "push")
	if err := os.RemoveAll(filepath.Join(p.dir, "templates")); err != nil {
		t.Fatal(err)
	}
	p.write("styles.css", "\xff\xfe")
	p.no(exitWrong, "styles.css isn't text in UTF-8", "theme", "push")
	p.write("styles.css", strings.Repeat("a", mostThemeBytes))
	p.no(exitWrong, "larger than 16 MB", "theme", "push")
	if err := os.Remove(filepath.Join(p.dir, "styles.css")); err != nil {
		t.Fatal(err)
	}
	if n := len(p.s.Calls("POST", "/api/v1/themes")); n > 0 {
		t.Errorf("%d calls", n)
	}
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(p.dir, "styles.css")); err != nil {
		t.Logf("no links on this computer: %v", err)
	} else {
		p.no(exitWrong, "styles.css is a link", "theme", "push")
		_ = os.Remove(filepath.Join(p.dir, "styles.css"))
	}
	p.ok("theme", "push")

	// The folder came from another Flawtrail.
	other := fake.New()
	t.Cleanup(other.Close)
	p.ok("login", other.URL)
	at := strings.TrimPrefix(other.URL, "http://")
	p.no(exitUsage, "The theme in this folder is from "+p.s.URL, "theme", "push", "--server", at)
	p.no(exitUsage, "The theme in this folder is from "+p.s.URL, "theme", "pull", "--server", at)
	if n := len(other.Calls("GET", "/api/v1/themes")) + len(other.Calls("POST", "/api/v1/themes")); n > 0 {
		t.Errorf("%d calls to the other one", n)
	}
}

// A server that isn't what it seems must not write where it likes.
func TestThemePullStaysInTheFolder(t *testing.T) {
	for _, name := range []string{"../evil.vue", "templates/../../evil.vue", `..\evil.vue`, "/evil.vue", "C:/evil.vue", "assets/../../evil.vue", ".git/hooks/pre-commit", ".flawtrail-theme", "templates/cover.vue\x00.vue", "run.cmd", `assets/..\..\evil.exe`, "assets/a:b"} {
		p := withTheme(t)
		p.s.AddTheme(fake.Theme{ID: "cmevil", Name: "Evil", Files: map[string]string{"theme.json": `{"name": "Evil"}`, name: "evil"}})
		p.no(exitWrong, "a file that this version doesn't know", "theme", "pull", "Evil", "in/evil")
		if _, err := os.Stat(filepath.Join(p.dir, "in", "evil")); err == nil {
			t.Errorf("%q: something was written", name)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	// Nor through a link in the folder.
	p := withTheme(t)
	outside := t.TempDir()
	p.write("k/.keep", "")
	if err := os.Symlink(outside, filepath.Join(p.dir, "k", "templates")); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := p.run("theme", "pull", "Kelpie Pay", "k", "--force"); code == 0 {
		t.Error("it wrote through a link")
	}
	if left, _ := os.ReadDir(outside); len(left) > 0 {
		t.Errorf("%v came outside", left)
	}
}

func TestThemeNames(t *testing.T) {
	for name, want := range map[string]string{"Kelpie Pay": "kelpie-pay", "Nordlys Energi / 2027": "nordlys-energi-2027", "Ærlig": "ærlig", "../..": "theme", "": "theme", "a" + strings.Repeat("-b", 60): "a" + strings.Repeat("-b", 29)} {
		if got := folderName(name); got != want {
			t.Errorf("%q is %q, not %q", name, got, want)
		}
	}
}

func TestThemeKit(t *testing.T) {
	p := somebody(t)
	t.Setenv("PATH", t.TempDir())
	p.no(exitNoCommand, "This takes flawtrail-theme, which isn't on this computer. It builds report themes without a Flawtrail", "theme", "dev")
	p.no(exitNoCommand, "npm install -g @flawtrail/theme-kit", "theme", "init", "--help")

	bin := t.TempDir()
	name, script := "flawtrail-theme", "#!/bin/sh\nprintf '%s|' \"$@\"\nexit 3\n"
	if runtime.GOOS == "windows" {
		name, script = "flawtrail-theme.cmd", "@echo %1^|%2^|%~3^|\r\n@exit /b 3\r\n"
		t.Setenv("PATH", bin+";"+os.Getenv("SystemRoot")+`\System32`)
	} else {
		t.Setenv("PATH", bin)
	}
	if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	p.no(3, "render|--json|my theme|", "theme", "render", "--json", "my theme")
}
