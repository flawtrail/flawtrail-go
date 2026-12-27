package main

import (
	"bytes"
	"testing"
)

func TestNotes(t *testing.T) {
	changes := "# Changelog\n\n## Unreleased\n\n- Later\n\n## 0.2.0\n\n- New\n- Fixed\n\n## 0.1.0\n\n- First\n"
	for version, want := range map[string]string{"0.2.0": "- New\n- Fixed\n", "0.1.0": "- First\n"} {
		if got, err := notesOf(changes, version); err != nil || got != want {
			t.Errorf("%s: %q %v", version, got, err)
		}
	}
	if _, err := notesOf(changes, "0.3.0"); err == nil {
		t.Error("a version that isn't there has notes")
	}
}

func TestToolchain(t *testing.T) {
	if got, err := toolchainOf("../../go.mod"); err != nil || got == "" {
		t.Error(got, err)
	}
}

func TestArchivesAreTheSameEachTime(t *testing.T) {
	files := []file{{"flawtrail", 0o755, []byte("tool")}, {"LICENSE", 0o644, []byte("MIT")}}
	for name, pack := range map[string]func([]file) ([]byte, error){"tar": tarball, "zip": zipped, "plain zip": plainZip} {
		a, err := pack(files)
		if err != nil {
			t.Fatal(name, err)
		}
		if b, err := pack(files); err != nil || !bytes.Equal(a, b) {
			t.Error(name, err)
		}
	}
}
