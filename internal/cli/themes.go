package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/internal/web"
)

// A report theme is a folder: theme.json with its values, styles.css, templates, components and
// assets. pull brings one here, push sends what changed, and a person publishes it in Flawtrail.

const (
	// themeFile remembers in a theme's folder which theme it is. It starts with a dot, so it is never
	// part of the theme.
	themeFile = ".flawtrail-theme"
	// mostThemeFiles and mostThemeBytes are more than any theme has.
	mostThemeFiles  = 500
	mostThemeBytes  = 16 << 20
	themeKit        = "flawtrail-theme"
	themeKitInstall = "npm install -g @flawtrail/theme-kit"
	themeKitGuide   = "https://flawtrail.com/docs/theme-kit"
)

// themeOrigin is which theme a folder has, and what its files said when it was last the same as there.
type themeOrigin struct {
	Address  string `json:"address"`
	ID       string `json:"theme"`
	Name     string `json:"name"`
	Revision string `json:"revision"`
	// Files are the SHA-256 of each.
	Files map[string]string `json:"files"`
}

func (a *app) themeCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "theme",
		Short: "Report themes: what reports look like",
		Long: `Work on report themes as files: templates, CSS, values, fonts and pictures. Pull one into a
folder, change it with your own editor, and push it back.

What you push is a draft. No report changes before a person publishes it in Flawtrail, and
the draft from before can be had back there.

You need the permission Make and edit report themes: tick it when you sign in, or give it to
an API key. init, dev, render and pack work without a Flawtrail. They are part of
flawtrail-theme, a program of its own that takes Node.js:

  ` + themeKitInstall + `

Its guide is at ` + themeKitGuide,
		Example: `  flawtrail theme list
  flawtrail theme pull "Kelpie Pay"
  flawtrail theme check kelpie-pay
  flawtrail theme push kelpie-pay`,
	}
	c.AddCommand(a.themeListCommand(), a.themePullCommand(), a.themePushCommand(), a.themeCheckCommand(),
		a.kitCommand("init", "Start a new theme in a folder"),
		a.kitCommand("dev", "See a theme's pages while you write it"),
		a.kitCommand("render", "Make a PDF, a Word file or pictures with a theme"),
		a.kitCommand("pack", "Put a theme in one file, to share it"))
	return c
}

func (a *app) themeListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the report themes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := a.connect()
			if err != nil {
				return err
			}
			list, err := s.client.Themes(cmd.Context())
			if err != nil {
				return err
			}
			return a.print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "There are no report themes yet.")
					return
				}
				t := &table{heads: []string{"NAME", "VERSION", "DRAFT", "ID"}, wide: 0}
				for _, l := range list {
					name, version, draft := l.Name, "not published", ""
					if l.IsDefault {
						name += " (default)"
					}
					if l.Published != nil {
						version = fmt.Sprint(l.Published.Version)
					}
					switch {
					case l.ChangedByAgent != nil:
						draft = "changed by " + first(l.ChangedByAgent.By, "an agent")
					case l.Unpublished:
						draft = "unpublished changes"
					}
					t.add(name, version, draft, l.ID)
				}
				a.table(w, t)
			})
		},
	}
}

// theme finds one by its name or id.
func (s *session) theme(ctx context.Context, ref string) (string, error) {
	list, err := s.client.Themes(ctx)
	if err != nil {
		return "", err
	}
	names := make([]string, len(list))
	for i, t := range list {
		if t.ID == ref || strings.EqualFold(t.Name, ref) {
			return t.ID, nil
		}
		names[i] = t.Name
	}
	have := "There are none yet"
	if len(names) > 0 {
		have = "There are " + strings.Join(names[:min(len(names), 20)], ", ")
	}
	return "", fail(exitNotFound, "there is no report theme called %q. %s", ref, have)
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// printOf is what a file says. Git on Windows ends the lines of a text in another way, which changes nothing.
func printOf(name string, b []byte) string {
	if !strings.HasPrefix(name, "assets/") {
		b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	}
	return hashOf(b)
}

func (a *app) themePullCommand() *cobra.Command {
	var force bool
	c := &cobra.Command{
		Use:   "pull [theme] [folder]",
		Short: "Get a theme as files",
		Long: `Get the draft of a theme as files, into a folder named after it or the one you say. In a folder
that has a theme already, it brings what is new there, and says so before it writes over
something you changed.

theme.json is written anew then. The version, publisher and licence in it are those that
Flawtrail knows, from when somebody shared the theme last.`,
		Example: `  flawtrail theme pull "Kelpie Pay"
  flawtrail theme pull "Kelpie Pay" themes/kelpie
  cd kelpie-pay && flawtrail theme pull`,
		Args: cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.pullTheme(cmd.Context(), args, force)
		},
	}
	c.Flags().BoolVar(&force, "force", false, "write over what you changed in the folder")
	return c
}

type pulledTheme struct {
	*flawtrail.Theme
	Folder   string   `json:"folder"`
	Revision string   `json:"revision"`
	Written  []string `json:"written"`
	Removed  []string `json:"removed"`
}

func (a *app) pullTheme(ctx context.Context, args []string, force bool) error {
	folder := a.dir
	if len(args) == 2 {
		folder = a.path(args[1])
	}
	var origin *themeOrigin
	if len(args) != 1 {
		var err error
		if origin, err = readThemeOrigin(folder); err != nil {
			return err
		}
	}
	if len(args) == 0 && origin == nil {
		return fail(exitUsage, "which theme? flawtrail theme list shows them, and flawtrail theme pull \"Kelpie Pay\" gets one")
	}
	s, err := a.connect()
	if err != nil {
		return err
	}
	if origin != nil && origin.Address != s.address {
		return notFromHere(folder, origin, s)
	}
	var id string
	if len(args) == 0 {
		id = origin.ID
	} else if id, err = s.theme(ctx, args[0]); err != nil {
		return err
	}
	theme, err := s.client.Theme(ctx, id, flawtrail.ThemeQuery{})
	if err != nil {
		return err
	}
	if len(args) == 1 {
		folder = a.path(folderName(theme.Name))
		if origin, err = readThemeOrigin(folder); err != nil {
			return err
		}
	}
	if origin != nil && (origin.ID != id || origin.Address != s.address) {
		return fail(exitWrong, "there is another theme in %s: %s, from %s. Say another folder", a.short(folder), origin.Name, origin.Address)
	}
	pulled := pulledTheme{Theme: &theme.Theme, Folder: folder, Revision: theme.Revision, Written: []string{}, Removed: []string{}}
	if origin != nil && origin.Revision == theme.Revision && !force {
		return a.print(pulled, func(w io.Writer) {
			fmt.Fprintf(w, "Nothing is new there. The files in %s stay as they are.\n", a.short(folder))
		})
	}
	if origin == nil {
		if there, err := os.ReadDir(folder); err == nil && slices.ContainsFunc(there, func(e fs.DirEntry) bool { return !strings.HasPrefix(e.Name(), ".") }) && !force {
			return fail(exitWrong, "there is something in %s already. Say another folder, or add --force to write the theme into it", a.short(folder))
		}
		origin = &themeOrigin{}
	}

	files := map[string][]byte{}
	for name, text := range theme.Files {
		files[name] = []byte(text)
	}
	hashes := map[string]string{}
	for _, asset := range theme.Assets {
		hashes[asset.File] = asset.SHA256
	}
	for name := range files {
		hashes[name] = printOf(name, files[name])
	}
	for name := range hashes {
		if !isThemeFile(name) {
			return fail(exitWrong, "the theme has a file that this version doesn't know: %s. Update it, or export the theme in Flawtrail", name)
		}
	}
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	// Nothing is written outside it, also not through a link.
	root, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close()
	here := func(name string) string {
		b, err := root.ReadFile(filepath.FromSlash(name))
		if err != nil {
			return ""
		}
		return printOf(name, b)
	}
	var write, remove, mine []string
	for name, hash := range hashes {
		now := here(name)
		if now == hash {
			continue
		}
		write = append(write, name)
		// Changed there and here. What is only gone here comes back.
		if now != "" && now != origin.Files[name] {
			mine = append(mine, name)
		}
	}
	for name, before := range origin.Files {
		if _, there := hashes[name]; there || !isThemeFile(name) {
			continue
		}
		if now := here(name); now == before {
			remove = append(remove, name)
		} else if now != "" {
			mine = append(mine, name)
		}
	}
	slices.Sort(write)
	slices.Sort(remove)
	slices.Sort(mine)
	if len(mine) > 0 && !force {
		return fail(exitLater, "you changed %s, and pulling would write over that. Push first, pull into another folder to compare, or add --force", listed(mine))
	}
	if force {
		for _, name := range mine {
			if _, there := hashes[name]; !there {
				remove = append(remove, name)
			}
		}
	}
	for _, asset := range theme.Assets {
		if !slices.Contains(write, asset.File) {
			continue
		}
		b, err := s.client.ThemeAsset(ctx, id, asset.ID)
		if err != nil {
			return err
		}
		if hashOf(b) != asset.SHA256 {
			return fail(exitWrong, "%s didn't arrive as it is there. Try again", asset.File)
		}
		files[asset.File] = b
	}
	for _, name := range write {
		local := filepath.FromSlash(name)
		if err := root.MkdirAll(filepath.Dir(local), 0o755); err != nil {
			return err
		}
		if err := root.WriteFile(local, files[name], 0o644); err != nil {
			return err
		}
	}
	for _, name := range remove {
		if err := root.Remove(filepath.FromSlash(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := (&themeOrigin{Address: s.address, ID: id, Name: theme.Name, Revision: theme.Revision, Files: hashes}).write(root); err != nil {
		return err
	}
	pulled.Written, pulled.Removed = append(pulled.Written, write...), append(pulled.Removed, remove...)
	return a.print(pulled, func(w io.Writer) {
		fmt.Fprintf(w, "%s is in %s: %s written", web.Plain(theme.Name), a.short(folder), count(len(write), "file", "files"))
		if len(remove) > 0 {
			fmt.Fprintf(w, ", %d removed", len(remove))
		}
		fmt.Fprintln(w, ".")
		if !theme.Works {
			fmt.Fprintln(w, "It doesn't work yet:")
			a.issues(w, theme.Issues)
		}
	})
}

func (a *app) themePushCommand() *cobra.Command {
	var force, fresh bool
	var to string
	c := &cobra.Command{
		Use:   "push [folder]",
		Short: "Send a theme, as a draft",
		Long: `Send the theme in this folder, or the one you say. It changes the draft of the theme it was
pulled from. A folder that was never pulled or pushed makes a new theme.

A person publishes it in Flawtrail. When somebody changed the theme there since you pulled
it, nothing is sent. A template with a mistake is sent, and you read where it is.`,
		Example: `  flawtrail theme push
  flawtrail theme push kelpie-pay
  flawtrail theme push kelpie-pay --new
  flawtrail theme push kelpie-pay --theme "Kelpie Pay"`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.pushTheme(cmd.Context(), a.themeFolder(args), to, fresh, force)
		},
	}
	f := c.Flags()
	f.BoolVar(&fresh, "new", false, "make a new theme, also when this folder has one already")
	f.StringVar(&to, "theme", "", "the theme to change, by its name or id, for a folder that wasn't pulled")
	f.BoolVar(&force, "force", false, "write over what somebody changed there. They can have it back in Flawtrail")
	c.MarkFlagsMutuallyExclusive("new", "theme")
	c.MarkFlagsMutuallyExclusive("new", "force")
	return c
}

func (a *app) pushTheme(ctx context.Context, folder, to string, fresh, force bool) error {
	files, err := a.readThemeFolder(folder)
	if err != nil {
		return err
	}
	origin, err := readThemeOrigin(folder)
	if err != nil {
		return err
	}
	if fresh {
		origin = nil
	}
	s, err := a.connect()
	if err != nil {
		return err
	}
	var saved *flawtrail.SavedTheme
	made := false
	switch {
	case origin == nil && to == "":
		made = true
		if saved, err = s.client.CreateTheme(ctx, flawtrail.NewTheme{Files: sending(files, nil)}); err != nil {
			if flawtrail.SameName(err) != "" {
				return fail(exitLater, "there is a theme with that name already. To change it, add --theme and its name. For a new one, give it another name in theme.json")
			}
			return a.refusedTheme(err)
		}
	default:
		id, revision := "", ""
		if to != "" {
			if id, err = s.theme(ctx, to); err != nil {
				return err
			}
		}
		if origin != nil && (to == "" || origin.ID == id) {
			if origin.Address != s.address {
				return notFromHere(folder, origin, s)
			}
			id, revision = origin.ID, origin.Revision
		}
		// What pictures and fonts it has already needn't be sent. Without a revision of our own, this one.
		there, err := s.client.Theme(ctx, id, flawtrail.ThemeQuery{Files: []string{"theme.json"}})
		if err != nil {
			return err
		}
		if revision == "" && there.Unpublished && !force {
			return fail(exitLater, "the theme %s has changes there that nobody published yet, and this would write over them. Pull it into another folder to compare, or add --force", there.Name)
		}
		if revision == "" || force {
			revision = there.Revision
		}
		if saved, err = s.client.UpdateTheme(ctx, id, flawtrail.ThemeUpdate{Revision: revision, Files: sending(files, there.Assets), Replace: true}); err != nil {
			if now, changed := flawtrail.ThemeNow(err); changed {
				what := "somebody changed the theme there since you pulled it"
				if len(now.ChangedFiles) > 0 {
					what = "somebody changed " + listed(now.ChangedFiles) + " there since you pulled it"
				}
				return fail(exitLater, "%s, so nothing was sent. Pull it into another folder to compare, or add --force to write over that", what)
			}
			return a.refusedTheme(err)
		}
	}
	hashes := map[string]string{}
	for name, b := range files {
		hashes[name] = printOf(name, b)
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := (&themeOrigin{Address: s.address, ID: saved.ThemeID, Name: saved.Name, Revision: saved.Revision, Files: hashes}).write(root); err != nil {
		return fmt.Errorf("the theme was sent, but this folder can't remember it: %w. Send it again with --theme %s", err, saved.ThemeID)
	}
	err = a.print(saved, func(w io.Writer) {
		switch {
		case made:
			fmt.Fprintf(w, "%s is there as a draft. A person publishes it: %s\n", web.Plain(saved.Name), web.Plain(saved.URL))
		case len(saved.Changed) == 0:
			fmt.Fprintf(w, "%s has it all already.\n", web.Plain(saved.Name))
		default:
			fmt.Fprintf(w, "Sent to %s, as a draft: %s. A person publishes it: %s\n", web.Plain(saved.Name), web.Plain(listed(saved.Changed)), web.Plain(saved.URL))
		}
		a.issues(w, saved.Notes)
		if !saved.Works {
			fmt.Fprintln(w, "\nIt doesn't work yet, and nobody can publish it before it does:")
			a.issues(w, saved.Issues)
		}
	})
	if err == nil && !saved.Works {
		return silent(exitWrong)
	}
	return err
}

func (a *app) themeCheckCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "check [folder]",
		Short: "Say what is wrong with a theme, by file and line",
		Long: `Say what is wrong with the theme in this folder, or the one you say. Flawtrail looks at it and
keeps nothing. flawtrail-theme check does the same on this computer.`,
		Example: `  flawtrail theme check
  flawtrail theme check kelpie-pay --json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			folder := a.themeFolder(args)
			files, err := a.readThemeFolder(folder)
			if err != nil {
				return err
			}
			origin, err := readThemeOrigin(folder)
			if err != nil {
				return err
			}
			s, err := a.connect()
			if err != nil {
				return err
			}
			check := flawtrail.ThemeCheck{Files: sending(files, nil), Replace: true}
			if origin != nil && origin.Address == s.address {
				check.ThemeID = origin.ID
			}
			done, err := s.client.CheckTheme(cmd.Context(), check)
			if err != nil && check.ThemeID != "" && flawtrail.StatusOf(err) == http.StatusNotFound {
				// Somebody took it away. The files are still here.
				check.ThemeID = ""
				done, err = s.client.CheckTheme(cmd.Context(), check)
			}
			if err != nil {
				return a.refusedTheme(err)
			}
			err = a.print(done, func(w io.Writer) {
				a.issues(w, done.Issues)
				a.issues(w, done.Notes)
				if done.Works {
					fmt.Fprintln(w, "It works.")
				}
			})
			if err == nil && !done.Works {
				return silent(exitWrong)
			}
			return err
		},
	}
}

// issues are lines that an editor can jump from.
func (a *app) issues(w io.Writer, list []flawtrail.ThemeIssue) {
	for _, i := range list {
		fmt.Fprintln(w, strings.Join(strings.Fields(web.Plain(i.String())), " "))
	}
}

// refusedTheme says what was wrong with files that weren't taken, each on its line.
func (a *app) refusedTheme(err error) error {
	list := flawtrail.ThemeIssues(err)
	if len(list) < 2 || a.json {
		return err
	}
	lines := make([]string, len(list))
	for i, issue := range list {
		lines[i] = issue.String()
	}
	return fail(exitWrong, "Nothing was sent, because Flawtrail can't read this as a theme:\n%s", strings.Join(lines, "\n"))
}

func notFromHere(folder string, origin *themeOrigin, s *session) error {
	return fail(exitUsage, "the theme in this folder is from %s, and you are working with %s. Choose the server with --server, or push it there as a new theme with --new", origin.Address, s.address)
}

func (a *app) themeFolder(args []string) string {
	if len(args) == 0 {
		return a.dir
	}
	return a.path(args[0])
}

// path is a path as somebody wrote it, seen from the folder they are in.
func (a *app) path(p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(a.dir, p)
}

// short is a folder as somebody in this one would write it.
func (a *app) short(folder string) string {
	if folder == a.dir {
		return "this folder"
	}
	if rel, err := filepath.Rel(a.dir, folder); err == nil && filepath.IsLocal(rel) {
		return rel
	}
	return folder
}

// themeFiles is what a theme can be made of, as Flawtrail knows it. Nothing else is sent, so that
// nobody sends a folder with something secret in it because they were in the wrong one.
var (
	themeFiles = regexp.MustCompile(`^(?:theme\.json|settings\.json|styles\.css|templates/[a-z][a-z0-9-]*(?:\.docx)?\.vue|components/[a-z][a-z0-9-]*(?:(?:\.docx)?\.vue|\.json|/(?:component\.json|template\.vue|styles\.css))|assets/[^./\\:*?"<>|\x00-\x1f][^/\\:*?"<>|\x00-\x1f]*)$`)
	// themeNotes are for people, and stay here.
	themeNotes = regexp.MustCompile(`^(?:CHANGELOG\.md|README\.md)$`)
	leftBehind = regexp.MustCompile(`(?i)^(?:\..*|Thumbs\.db|desktop\.ini)$`)
)

func isThemeFile(name string) bool {
	return themeFiles.MatchString(name) && filepath.IsLocal(filepath.FromSlash(name)) && path.Clean(name) == name
}

// readThemeFolder reads the files of a theme, by their path in the folder.
func (a *app) readThemeFolder(folder string) (map[string][]byte, error) {
	if info, err := os.Stat(filepath.Join(folder, "theme.json")); err != nil || !info.Mode().IsRegular() {
		return nil, fail(exitUsage, "there is no theme.json in %s, so it isn't the folder of a theme. flawtrail theme pull gets one, and flawtrail theme init starts one", folder)
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	files, size := map[string][]byte{}, 0
	err = fs.WalkDir(root.FS(), ".", func(name string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		if leftBehind.MatchString(e.Name()) {
			if e.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if e.IsDir() || themeNotes.MatchString(name) {
			return nil
		}
		if !isThemeFile(name) {
			hint := ""
			if isThemeFile(strings.ToLower(name)) {
				hint = ". Names are in small letters"
			}
			return fail(exitWrong, "%s isn't a file a theme has%s. Nothing was sent. Move it somewhere else, or give it a name that starts with a dot", name, hint)
		}
		if !e.Type().IsRegular() {
			return fail(exitWrong, "%s is a link. Put the file itself there", name)
		}
		if len(files) == mostThemeFiles {
			return fail(exitWrong, "there are more than %d files in %s. Is it the folder of a theme?", mostThemeFiles, folder)
		}
		b, err := root.ReadFile(name)
		if err != nil {
			return err
		}
		if size += len(b); size > mostThemeBytes {
			return fail(exitWrong, "the theme is larger than %d MB, and Flawtrail takes no such theme. Pictures are the largest part, as a rule", mostThemeBytes>>20)
		}
		if !strings.HasPrefix(name, "assets/") && !utf8.Valid(b) {
			return fail(exitWrong, "%s isn't text in UTF-8", name)
		}
		files[name] = b
		return nil
	})
	return files, err
}

// sending are the files as they are sent. there are pictures and fonts that needn't be.
func sending(files map[string][]byte, there []flawtrail.ThemeAsset) map[string]*string {
	out := map[string]*string{}
	for name, b := range files {
		if !strings.HasPrefix(name, "assets/") {
			out[name] = new(string(b))
			continue
		}
		if !slices.ContainsFunc(there, func(a flawtrail.ThemeAsset) bool { return a.File == name && a.SHA256 == hashOf(b) }) {
			out[name] = new(base64.StdEncoding.EncodeToString(b))
		}
	}
	return out
}

// readThemeOrigin is nil for a folder that was never pulled or pushed.
func readThemeOrigin(folder string) (*themeOrigin, error) {
	b, err := os.ReadFile(filepath.Join(folder, themeFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	o := &themeOrigin{}
	if err := json.Unmarshal(b, o); err != nil || o.ID == "" {
		return nil, fail(exitWrong, "%s can't be read. Delete it, and say which theme this is with flawtrail theme push --theme", filepath.Join(folder, themeFile))
	}
	return o, nil
}

func (o *themeOrigin) write(root *os.Root) error {
	b, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return err
	}
	return root.WriteFile(themeFile, append(b, '\n'), 0o644)
}

var notInNames = regexp.MustCompile(`[^\pL\pN]+`)

// folderName is a theme's name as a folder.
func folderName(name string) string {
	r := []rune(strings.Trim(notInNames.ReplaceAllString(strings.ToLower(name), "-"), "-"))
	return first(strings.Trim(string(r[:min(len(r), 60)]), "-"), "theme")
}

// listed names some of them, and says how many more there are.
func listed(names []string) string {
	const most = 4
	switch n := len(names); {
	case n == 1:
		return names[0]
	case n > most:
		return fmt.Sprintf("%s and %d more", strings.Join(names[:most-1], ", "), n-most+1)
	default:
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
}

// kitCommand hands over to flawtrail-theme, which has the engine that lays out reports.
func (a *app) kitCommand(name, short string) *cobra.Command {
	return &cobra.Command{
		Use:                name + " …",
		Short:              short + " (with " + themeKit + ")",
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			program, err := exec.LookPath(themeKit)
			if err != nil {
				return fail(exitNoCommand, "this takes %s, which isn't on this computer. It builds report themes without a Flawtrail: the pages while you write, PDFs, Word files and checks. %s gets it", themeKit, themeKitInstall)
			}
			run := exec.Command(program, append([]string{name}, args...)...)
			run.Dir = a.dir
			run.Stdin, run.Stdout, run.Stderr = a.in, a.out, a.err
			if a.files[0] != nil {
				run.Stdin, run.Stdout, run.Stderr = a.files[0], a.files[1], a.files[2]
			}
			// The terminal gives Ctrl C to it too. We only have to outlive it.
			signals := make(chan os.Signal, 1)
			signal.Notify(signals, os.Interrupt)
			defer signal.Stop(signals)
			err = run.Run()
			var ended *exec.ExitError
			if errors.As(err, &ended) {
				return silent(max(ended.ExitCode(), exitWrong))
			}
			if err != nil {
				return fail(exitCantStart, "%s can't be started: %v", themeKit, err)
			}
			return nil
		},
	}
}
