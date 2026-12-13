package facts

import (
	"runtime"
	"testing"
)

func TestCollectOnHost(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("os-release collection is linux-only")
	}
	f, err := Collect()
	if err != nil {
		t.Skipf("no os-release on this host: %v", err)
	}
	if f.OS.Summary() == "" || f.OS.Summary() == "unknown OS" {
		t.Fatalf("unexpected summary: %+v", f.OS)
	}
}