package fake

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
)

// Theme is a report theme there.
type Theme struct {
	ID, Name string
	// Files are its texts, and what is in assets/ as it is.
	Files map[string]string
	// Published is whether a person published it, and Unpublished whether the draft says something else.
	Published, Unpublished bool
	edits                  int
	// before is what each file said at every revision.
	before []map[string]string
}

func (t *Theme) revision() string { return fmt.Sprintf("%s-r%d", t.ID, t.edits) }

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// AddTheme adds one that somebody made there.
func (s *Server) AddTheme(t Theme) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t.before = []map[string]string{maps.Clone(t.Files)}
	s.themes = append(s.themes, &t)
}

// EditTheme is somebody who changes a file there. An empty text takes it away.
func (s *Server) EditTheme(id, file, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.themes {
		if t.ID == id {
			files := maps.Clone(t.Files)
			if files[file] = text; text == "" {
				delete(files, file)
			}
			t.save(files)
		}
	}
}

// Theme returns one as it is now.
func (s *Server) Theme(name string) Theme {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.themes {
		if t.Name == name {
			return *t
		}
	}
	return Theme{}
}

func (t *Theme) save(files map[string]string) (changed []string) {
	changed = differing(t.Files, files)
	if len(changed) > 0 {
		t.Files, t.Unpublished = files, true
		t.edits++
		t.before = append(t.before, maps.Clone(files))
	}
	return changed
}

func differing(a, b map[string]string) []string {
	out := []string{}
	for name, text := range a {
		if other, ok := b[name]; !ok || other != text {
			out = append(out, name)
		}
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func (t *Theme) about() map[string]any {
	var published any
	if t.Published {
		published = map[string]any{"version": 1, "date": "2026-12-04T10:02:00.000Z"}
	}
	return map[string]any{"id": t.ID, "name": t.Name, "description": "", "isDefault": false, "archived": false, "published": published, "unpublished": t.Unpublished, "changedByAgent": nil, "updatedAt": "2026-12-29T09:00:00.000Z", "url": "https://pentest.example.com/settings/themes/" + t.ID}
}

func (t *Theme) assets() []any {
	out := []any{}
	for _, name := range slices.Sorted(maps.Keys(t.Files)) {
		if file, ok := strings.CutPrefix(name, "assets/"); ok {
			id, _, _ := strings.Cut(file, ".")
			out = append(out, map[string]any{"id": id, "file": name, "name": file, "type": "font/woff2", "size": len(t.Files[name]), "sha256": hashOf(t.Files[name])})
		}
	}
	return out
}

// issues finds the tag <broken>, wherever it is.
func issues(files map[string]string) []any {
	out := []any{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		for i, line := range strings.Split(files[name], "\n") {
			if at := strings.Index(line, "<broken"); at >= 0 && strings.HasSuffix(name, ".vue") {
				out = append(out, map[string]any{"file": name, "line": i + 1, "column": at + 1, "message": "There is no component called broken."})
			}
		}
	}
	return out
}

func texts(files map[string]string, only []string) map[string]string {
	out := map[string]string{}
	for name, text := range files {
		if !strings.HasPrefix(name, "assets/") && (len(only) == 0 || slices.Contains(only, name)) {
			out[name] = text
		}
	}
	return out
}

func refuse(w http.ResponseWriter, status int, message string, data map[string]any) {
	answer(w, status, map[string]any{"statusCode": status, "statusMessage": message, "message": message, "data": data})
}

// themesAPI is /api/v1/themes. parts are what comes after that.
func (s *Server) themesAPI(w http.ResponseWriter, r *http.Request, parts []string, in map[string]any) {
	// What was sent, in a theme that has this already.
	sent := func(now map[string]string) (map[string]string, string, bool) {
		files := maps.Clone(now)
		if files == nil {
			files = map[string]string{}
		}
		changes, _ := in["files"].(map[string]any)
		if in["replace"] == true {
			for name := range now {
				if !strings.HasPrefix(name, "assets/") {
					delete(files, name)
				}
			}
		}
		for name, v := range changes {
			text, ok := v.(string)
			if !ok {
				delete(files, name)
				continue
			}
			if strings.HasPrefix(name, "assets/") {
				b, err := base64.StdEncoding.DecodeString(text)
				if err != nil {
					refuse(w, 400, name+" has to be base64.", nil)
					return nil, "", false
				}
				text = string(b)
			}
			files[name] = text
		}
		var about struct {
			Name   string
			Assets []struct{ File string }
		}
		if err := json.Unmarshal([]byte(files["theme.json"]), &about); err != nil {
			refuse(w, 400, "theme.json:2:1: This isn't JSON.", map[string]any{"issues": []any{
				map[string]any{"file": "theme.json", "line": 2, "column": 1, "message": "This isn't JSON."},
				map[string]any{"file": "settings.json", "message": "It can't be read either."},
			}})
			return nil, "", false
		}
		for name := range files {
			if strings.HasPrefix(name, "assets/") && !slices.ContainsFunc(about.Assets, func(a struct{ File string }) bool { return a.File == name }) {
				delete(files, name)
			}
		}
		return files, about.Name, true
	}
	saved := func(t *Theme, changed []string) map[string]any {
		wrong := issues(t.Files)
		return map[string]any{"themeId": t.ID, "name": t.Name, "revision": t.revision(), "changed": changed, "works": len(wrong) == 0, "issues": wrong, "notes": []any{}, "assets": []any{}, "url": t.about()["url"], "message": "Saved as a draft."}
	}

	if len(parts) == 0 {
		if r.Method == http.MethodGet {
			list := []any{}
			for _, t := range s.themes {
				list = append(list, t.about())
			}
			answer(w, 200, list)
			return
		}
		files, name, ok := sent(nil)
		if !ok {
			return
		}
		for _, t := range s.themes {
			if t.Name == name {
				refuse(w, 409, fmt.Sprintf("There is a theme called %q already.", name), map[string]any{"id": t.ID})
				return
			}
		}
		t := &Theme{ID: fmt.Sprintf("cmtheme%d", len(s.themes)+1), Name: name, before: []map[string]string{{}}}
		s.themes = append(s.themes, t)
		answer(w, 201, saved(t, t.save(files)))
		return
	}
	if parts[0] == "reference" {
		answer(w, 200, map[string]any{"topic": r.URL.Query().Get("topic"), "text": "theme.json has the values."})
		return
	}
	if parts[0] == "check" {
		var now map[string]string
		if id, _ := in["themeId"].(string); id != "" {
			i := slices.IndexFunc(s.themes, func(t *Theme) bool { return t.ID == id })
			if i < 0 {
				No(w, 404, "That theme doesn't exist or was deleted.")
				return
			}
			now = s.themes[i].Files
		}
		if files, _, ok := sent(now); ok {
			wrong := issues(files)
			answer(w, 200, map[string]any{"works": len(wrong) == 0, "issues": wrong, "notes": []any{}, "message": "Checked."})
		}
		return
	}
	i := slices.IndexFunc(s.themes, func(t *Theme) bool { return t.ID == parts[0] })
	if i < 0 {
		No(w, 404, "That theme doesn't exist or was deleted.")
		return
	}
	t := s.themes[i]
	switch {
	case len(parts) == 2 && parts[1] == "preview":
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("\x89PNG\r\n\x1a\npages"))
	case len(parts) == 2 && parts[1] == "export":
		answer(w, 200, map[string]any{"format": "flawtrail-theme", "name": t.Name})
	case len(parts) == 3 && parts[1] == "assets":
		for name, text := range t.Files {
			if strings.HasPrefix(name, "assets/"+parts[2]+".") {
				w.Header().Set("Content-Type", "font/woff2")
				_, _ = w.Write([]byte(text))
				return
			}
		}
		No(w, 404, "That theme has no such file.")
	case r.Method == http.MethodPatch:
		if in["revision"] != t.revision() {
			now := map[string]any{"themeId": t.ID, "revision": t.revision(), "files": map[string]string{}}
			for n, was := range t.before {
				if in["revision"] == fmt.Sprintf("%s-r%d", t.ID, n) {
					now["changedFiles"] = differing(was, t.Files)
				}
			}
			refuse(w, 409, "Somebody changed this theme since you read it.", map[string]any{"code": "changed", "now": now})
			return
		}
		if files, _, ok := sent(t.Files); ok {
			answer(w, 200, saved(t, t.save(files)))
		}
	default:
		var only []string
		if list := r.URL.Query().Get("files"); list != "" {
			only = strings.Split(list, ",")
		}
		wrong := issues(t.Files)
		full := t.about()
		maps.Copy(full, map[string]any{"revision": t.revision(), "works": len(wrong) == 0, "issues": wrong, "files": texts(t.Files, only), "assets": t.assets()})
		answer(w, 200, full)
	}
}
