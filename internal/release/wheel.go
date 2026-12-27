package main

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"debug/macho"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"regexp"
	"strings"
)

// The tool is on PyPI too, as flawtrail-cli, so that pipx and uv can install it. A wheel is a zip
// file with the finished program in it, and nothing of Python.
const project = "flawtrail_cli"

//go:embed pypi.md
var aboutTheTool string

// wheel packs the program for one system. It returns the name of the file as well, because pip
// goes by that.
func wheel(version, system, arch string, tool, licence, others []byte) (string, []byte, error) {
	version, err := pythonVersion(version)
	if err != nil {
		return "", nil, err
	}
	platforms, err := platformsOf(system, arch, tool)
	if err != nil {
		return "", nil, err
	}
	program := "flawtrail"
	if system == "windows" {
		program = "flawtrail.exe"
	}
	base := project + "-" + version
	info := base + ".dist-info/"
	tags := ""
	for _, p := range platforms {
		tags += "Tag: py3-none-" + p + "\n"
	}
	files := []file{
		{base + ".data/scripts/" + program, 0o755, tool},
		{info + "METADATA", 0o644, []byte(metadata(version))},
		{info + "WHEEL", 0o644, []byte("Wheel-Version: 1.0\nGenerator: flawtrail-go\nRoot-Is-Purelib: false\n" + tags)},
		{info + "licenses/LICENSE", 0o644, licence},
		{info + "licenses/THIRD-PARTY.txt", 0o644, others},
	}
	var record strings.Builder
	for _, f := range files {
		sum := sha256.Sum256(f.data)
		fmt.Fprintf(&record, "%s,sha256=%s,%d\n", f.name, base64.RawURLEncoding.EncodeToString(sum[:]), len(f.data))
	}
	record.WriteString(info + "RECORD,,\n")
	b, err := plainZip(append(files, file{info + "RECORD", 0o644, []byte(record.String())}))
	return base + "-py3-none-" + strings.Join(platforms, ".") + ".whl", b, err
}

func metadata(version string) string {
	return `Metadata-Version: 2.4
Name: flawtrail-cli
Version: ` + version + `
Summary: Hand in pentest findings with proof, and keep the activity log, in Flawtrail from a terminal
Keywords: pentest,security,findings,reporting,cli
Author: Flawtrail
License-Expression: MIT
License-File: LICENSE
License-File: THIRD-PARTY.txt
Classifier: Development Status :: 4 - Beta
Classifier: Environment :: Console
Classifier: Intended Audience :: Information Technology
Classifier: Operating System :: MacOS
Classifier: Operating System :: Microsoft :: Windows
Classifier: Operating System :: POSIX :: Linux
Classifier: Programming Language :: Go
Classifier: Topic :: Security
Requires-Python: >=3.8
Project-URL: Homepage, https://flawtrail.com
Project-URL: Source, https://github.com/flawtrail/flawtrail-go
Project-URL: Changelog, https://github.com/flawtrail/flawtrail-go/blob/main/CHANGELOG.md
Description-Content-Type: text/markdown

` + aboutTheTool
}

// platformsOf is what pip calls the systems that a program runs on.
func platformsOf(system, arch string, tool []byte) ([]string, error) {
	switch system + "/" + arch {
	case "windows/amd64":
		return []string{"win_amd64"}, nil
	case "windows/arm64":
		return []string{"win_arm64"}, nil
	case "linux/amd64", "linux/arm64":
		cpu := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[arch]
		// Nothing is linked with C, so it doesn't matter which one a system has.
		return []string{"manylinux2014_" + cpu, "manylinux_2_17_" + cpu, "musllinux_1_1_" + cpu}, nil
	case "darwin/amd64", "darwin/arm64":
		oldest, err := oldestMac(tool)
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("macosx_%d_0_%s", oldest, map[string]string{"amd64": "x86_64", "arm64": "arm64"}[arch])}, nil
	}
	return nil, fmt.Errorf("pip has no name here for %s/%s", system, arch)
}

// oldestMac reads from the program which macOS it needs. That goes up with new versions of Go.
func oldestMac(tool []byte) (uint32, error) {
	const buildVersion = 0x32 // LC_BUILD_VERSION: its kind, its size, the platform, the oldest system
	f, err := macho.NewFile(bytes.NewReader(tool))
	if err != nil {
		return 0, err
	}
	for _, l := range f.Loads {
		if b := l.Raw(); len(b) >= 16 && f.ByteOrder.Uint32(b) == buildVersion {
			return f.ByteOrder.Uint32(b[12:]) >> 16, nil
		}
	}
	return 0, errors.New("the program for macOS doesn't say which one it needs")
}

// pythonVersion is how Python writes a version: 0.2.0-beta.1 is 0.2.0b1 there.
func pythonVersion(v string) (string, error) {
	m := regexp.MustCompile(`^(\d+\.\d+\.\d+)(?:-(alpha|beta|rc)\.(\d+))?$`).FindStringSubmatch(v)
	if m == nil {
		return "", fmt.Errorf("PyPI takes no version %s: write it as 1.2.3, or 1.2.3-beta.1", v)
	}
	return m[1] + map[string]string{"alpha": "a", "beta": "b", "rc": "rc"}[m[2]] + m[3], nil
}

// plainZip has the size of each file in front of it, and not only after it as in zipped: PyPI is
// strict about what can be read in two ways.
func plainZip(files []file) ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range files {
		var small bytes.Buffer
		c, err := flate.NewWriter(&small, flate.BestCompression)
		if err != nil {
			return nil, err
		}
		if _, err := c.Write(f.data); err != nil {
			return nil, err
		}
		if err := c.Close(); err != nil {
			return nil, err
		}
		h := &zip.FileHeader{
			Name: f.name, Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(f.data),
			CompressedSize64: uint64(small.Len()), UncompressedSize64: uint64(len(f.data)),
		}
		//lint:ignore SA1019 CreateRaw doesn't look at Modified
		h.ModifiedDate = 1<<5 | 1 // the first of January 1980, as in always
		h.SetMode(os.FileMode(f.mode))
		w, err := z.CreateRaw(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(small.Bytes()); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
