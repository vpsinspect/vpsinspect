package facts

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("parse addr %q: %v", s, err)
	}
	return addr
}

func writeRootFile(t *testing.T, root, abs, content string, mode os.FileMode) string {
	t.Helper()
	full := filepath.Join(root, strings.TrimPrefix(abs, "/"))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatalf("chmod %s: %v", full, err)
	}
	return full
}
