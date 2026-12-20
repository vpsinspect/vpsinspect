package facts

import (
	"strings"
	"testing"
)

const ubuntu2404 = `PRETTY_NAME="Ubuntu 24.04.3 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.3 LTS (Noble Numbat)"
ID=ubuntu
ID_LIKE=debian
`

func TestParseOSReleaseUbuntu(t *testing.T) {
	info, err := parseOSRelease(strings.NewReader(ubuntu2404))
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != "ubuntu" {
		t.Fatalf("ID: got %q", info.ID)
	}
	if info.VersionID != "24.04" {
		t.Fatalf("VersionID: got %q", info.VersionID)
	}
	if info.PrettyName != "Ubuntu 24.04.3 LTS" {
		t.Fatalf("PrettyName: got %q", info.PrettyName)
	}
	if got := info.Summary(); got != "Ubuntu 24.04.3 LTS" {
		t.Fatalf("Summary: got %q", got)
	}
}

func TestParseOSReleaseMissingID(t *testing.T) {
	_, err := parseOSRelease(strings.NewReader("VERSION_ID=24.04\n"))
	if err == nil {
		t.Fatal("expected error")
	}
}
