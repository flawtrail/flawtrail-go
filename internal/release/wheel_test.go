package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestPythonVersion(t *testing.T) {
	for v, want := range map[string]string{"0.1.0": "0.1.0", "0.2.0-beta.1": "0.2.0b1", "1.0.0-alpha.12": "1.0.0a12", "1.0.0-rc.2": "1.0.0rc2"} {
		if got, err := pythonVersion(v); err != nil || got != want {
			t.Errorf("%s: %q %v", v, got, err)
		}
	}
	for _, v := range []string{"", "1.0", "v1.0.0", "1.0.0-dev", "1.0.0-beta", "1.0.0+x"} {
		if got, err := pythonVersion(v); err == nil {
			t.Errorf("%s became %s", v, got)
		}
	}
}

func TestWheel(t *testing.T) {
	name, b, err := wheel("0.1.0", "linux", "arm64", []byte("the program"), []byte("MIT"), []byte("others"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "flawtrail_cli-0.1.0-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.musllinux_1_1_aarch64.whl"; name != want {
		t.Errorf("it is called %s", name)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	texts, record := map[string]string{}, ""
	for _, f := range z.File {
		if f.Flags&0x8 != 0 {
			t.Errorf("the size of %s comes after it", f.Name)
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		text, err := io.ReadAll(r) // also says when the checksum is wrong
		if err != nil {
			t.Fatal(f.Name, err)
		}
		_, short, _ := strings.Cut(f.Name, "/")
		texts[short] = string(text)
		if short == "scripts/flawtrail" && f.Mode().Perm() != 0o755 {
			t.Errorf("the program can't be run: %v", f.Mode())
		}
		if short != "RECORD" {
			sum := sha256.Sum256(text)
			record += fmt.Sprintf("%s,sha256=%s,%d\n", f.Name, base64.RawURLEncoding.EncodeToString(sum[:]), len(text))
		}
	}
	if texts["scripts/flawtrail"] != "the program" || texts["licenses/LICENSE"] != "MIT" || texts["licenses/THIRD-PARTY.txt"] != "others" {
		t.Errorf("not all is in it: %v", texts)
	}
	if want := record + "flawtrail_cli-0.1.0.dist-info/RECORD,,\n"; texts["RECORD"] != want {
		t.Errorf("RECORD is\n%s\nand not\n%s", texts["RECORD"], want)
	}
	if n := strings.Count(texts["WHEEL"], "\nTag: py3-none-"); n != 3 {
		t.Errorf("WHEEL has %d tags", n)
	}
	head, body, _ := strings.Cut(texts["METADATA"], "\n\n")
	if !strings.Contains(head, "\nVersion: 0.1.0\n") || body != aboutTheTool {
		t.Errorf("METADATA is\n%s", texts["METADATA"])
	}
}

func TestEverySystemHasAName(t *testing.T) {
	for _, s := range systems {
		if s.os == "darwin" {
			continue // read from the program itself
		}
		if p, err := platformsOf(s.os, s.arch, nil); err != nil || len(p) == 0 {
			t.Error(s, p, err)
		}
	}
}
