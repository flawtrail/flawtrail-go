// The command release builds the files of a release into dist/:
//
//	go run ./internal/release
//
// Whoever runs it on the same commit gets the same bytes, on any system: the version of Go is
// the one in go.mod, no path or time of the computer goes in, and nothing is linked with C.
// With -tag it first checks that the tag, the code and CHANGELOG.md name the same version.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/flawtrail/flawtrail-go"
)

const (
	dist    = "dist"
	program = "./cmd/flawtrail"
)

var systems = []struct{ os, arch string }{
	{"windows", "amd64"}, {"windows", "arm64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"linux", "amd64"}, {"linux", "arm64"},
}

// always is the time of every file in an archive. A zip file can't have an earlier one.
var always = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

type file struct {
	name string
	mode int64
	data []byte
}

func main() {
	tag := flag.String("tag", "", "the tag of the release, such as v0.1.0")
	flag.Parse()
	if err := release(*tag); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func release(tag string) error {
	if tag != "" && tag != "v"+flawtrail.Version {
		return fmt.Errorf("the tag is %s, but Version in flawtrail.go is %s", tag, flawtrail.Version)
	}
	changes, err := os.ReadFile("CHANGELOG.md")
	if err != nil {
		return err
	}
	notes, err := notesOf(string(changes), flawtrail.Version)
	if err != nil && tag != "" {
		return err
	}
	toolchain, err := toolchainOf("go.mod")
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dist); err != nil {
		return err
	}
	if err := os.Mkdir(dist, 0o755); err != nil {
		return err
	}
	licences, err := thirdParty(toolchain)
	if err != nil {
		return err
	}
	along := []file{{"THIRD-PARTY.txt", 0o644, licences}}
	for _, name := range []string{"LICENSE", "README.md", "CHANGELOG.md"} {
		b, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		along = append(along, file{name, 0o644, b})
	}
	var sums strings.Builder
	keep := func(name string, b []byte) error {
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(b), name)
		return os.WriteFile(filepath.Join(dist, name), b, 0o644)
	}
	for _, s := range systems {
		name := fmt.Sprintf("flawtrail_%s_%s_%s", flawtrail.Version, s.os, s.arch)
		tool, pack, end := "flawtrail", tarball, ".tar.gz"
		if s.os == "windows" {
			tool, pack, end = "flawtrail.exe", zipped, ".zip"
		}
		b, err := build(toolchain, s.os, s.arch)
		if err != nil {
			return err
		}
		archive, err := pack(append([]file{{tool, 0o755, b}}, along...))
		if err != nil {
			return err
		}
		if err := keep(name+end, archive); err != nil {
			return err
		}
		name, archive, err = wheel(flawtrail.Version, s.os, s.arch, b, along[1].data, licences)
		if err != nil {
			return err
		}
		if err := keep(name, archive); err != nil {
			return err
		}
	}
	fmt.Print(sums.String())
	if err := os.WriteFile(filepath.Join(dist, "notes.md"), []byte(notes), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dist, "SHA256SUMS"), []byte(sums.String()), 0o644)
}

// toolchainOf reads which Go builds a release, so that a newer one on this computer doesn't.
func toolchainOf(mod string) (string, error) {
	b, err := os.ReadFile(mod)
	if err != nil {
		return "", err
	}
	m := regexp.MustCompile(`(?m)^toolchain (go[0-9.]+)\s*$`).FindSubmatch(b)
	if m == nil {
		return "", errors.New("go.mod has no line that starts with toolchain")
	}
	return string(m[1]), nil
}

// notesOf is what the changelog says about a version.
func notesOf(changes, version string) (string, error) {
	_, after, found := strings.Cut("\n"+changes, "\n## "+version+"\n")
	if !found {
		return "", fmt.Errorf("CHANGELOG.md has no heading %q", "## "+version)
	}
	notes, _, _ := strings.Cut(after, "\n## ")
	return strings.TrimSpace(notes) + "\n", nil
}

// run runs Go without the settings of this computer that change what comes out.
func run(toolchain, system, arch string, args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN="+toolchain, "GOOS="+system, "GOARCH="+arch, "CGO_ENABLED=0",
		"GOAMD64=v1", "GOARM64=v8.0", "GOFLAGS=-mod=readonly", "GOEXPERIMENT=", "GOFIPS140=off", "GOWORK=off")
	var said bytes.Buffer
	cmd.Stderr = &said
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s for %s/%s: %w\n%s", strings.Join(args, " "), system, arch, err, said.String())
	}
	return out, nil
}

func build(toolchain, system, arch string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "flawtrail-release")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	out := filepath.Join(dir, "flawtrail")
	// Without what Git says, so that the source from an archive gives the same file.
	if _, err := run(toolchain, system, arch, "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", out, program); err != nil {
		return nil, err
	}
	return os.ReadFile(out)
}

// thirdParty is the licences of all that is in the tool, for any system.
func thirdParty(toolchain string) ([]byte, error) {
	type module struct {
		Path, Version, Dir string
		Main               bool
	}
	modules := map[string]module{}
	for _, s := range systems {
		out, err := run(toolchain, s.os, s.arch, "list", "-deps", "-json=Module", program)
		if err != nil {
			return nil, err
		}
		for d := json.NewDecoder(bytes.NewReader(out)); ; {
			var p struct{ Module *module }
			if err := d.Decode(&p); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return nil, err
			}
			if p.Module != nil && !p.Module.Main {
				modules[p.Module.Path] = *p.Module
			}
		}
	}
	root, err := run(toolchain, "linux", "amd64", "env", "GOROOT")
	if err != nil {
		return nil, err
	}
	list := []module{{Path: "The Go programming language", Version: strings.TrimPrefix(toolchain, "go"), Dir: strings.TrimSpace(string(root))}}
	names := make([]string, 0, len(modules))
	for name := range modules {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		list = append(list, modules[name])
	}
	var b strings.Builder
	b.WriteString("The flawtrail command line tool has these in it, under their own licences.\n")
	for _, m := range list {
		texts, err := licencesIn(m.Dir)
		if err != nil {
			return nil, err
		}
		if len(texts) == 0 {
			return nil, fmt.Errorf("%s has no licence that can go along", m.Path)
		}
		fmt.Fprintf(&b, "\n%s\n%s %s\n%[1]s\n", strings.Repeat("-", 80), m.Path, m.Version)
		for _, t := range texts {
			b.WriteString("\n" + t + "\n")
		}
	}
	return []byte(b.String()), nil
}

func licencesIn(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name := strings.ToUpper(e.Name())
		if e.IsDir() || !strings.HasPrefix(name, "LICEN") && !strings.HasPrefix(name, "COPYING") && !strings.HasPrefix(name, "NOTICE") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n")))
	}
	return out, nil
}

func tarball(files []file) ([]byte, error) {
	var b bytes.Buffer
	z, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	t := tar.NewWriter(z)
	for _, f := range files {
		if err := t.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: f.name, Mode: f.mode, Size: int64(len(f.data)), ModTime: always, Format: tar.FormatUSTAR}); err != nil {
			return nil, err
		}
		if _, err := t.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(t.Close(), z.Close()); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func zipped(files []file) ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range files {
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: always}
		h.SetMode(os.FileMode(f.mode))
		w, err := z.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
