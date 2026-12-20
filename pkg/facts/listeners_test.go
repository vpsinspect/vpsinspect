package facts

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDecodeProcAddr(t *testing.T) {
	cases := []struct {
		in     string
		addr   string
		family string
		ok     bool
	}{
		{"0100007F", "127.0.0.1", "ipv4", true},
		{"00000000", "0.0.0.0", "ipv4", true},
		{"00000000000000000000000001000000", "::1", "ipv6", true},
		{"0000000000000000FFFF00000100007F", "127.0.0.1", "ipv4", true},
		{"6B000002", "2.0.0.107", "ipv4", true},
		{"short", "", "", false},
		{"zzzzzzzz", "", "", false},
	}
	for _, tc := range cases {
		addr, family, ok := decodeProcAddr(tc.in)
		if ok != tc.ok {
			t.Fatalf("%s: ok=%v want %v", tc.in, ok, tc.ok)
		}
		if !ok {
			continue
		}
		if addr.String() != tc.addr || family != tc.family {
			t.Fatalf("%s: got %s/%s want %s/%s", tc.in, addr, family, tc.addr, tc.family)
		}
	}
}

func TestClassifyScope(t *testing.T) {
	cases := map[string]string{
		"0.0.0.0":       "public",
		"::":            "public",
		"127.0.0.1":     "loopback",
		"::1":           "loopback",
		"10.1.2.3":      "private",
		"172.16.0.5":    "private",
		"192.168.1.5":   "private",
		"100.64.1.1":    "private",
		"169.254.1.1":   "private",
		"198.51.100.10": "public",
		"203.0.113.5":   "public",
		"2001:db8::1":   "public",
		"fd00::1":       "private",
	}
	for in, want := range cases {
		addr := mustAddr(t, in)
		if got := classifyScope(addr); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
}

func TestParseProcNet(t *testing.T) {
	text := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0
   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0016 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 33333 1 0000000000000000 100 0 0 10 0
bad line
`
	got := parseProcNet(text, "tcp")
	if len(got) != 2 {
		t.Fatalf("got %d listeners, want 2: %+v", len(got), got)
	}
	if got[0].addr.String() != "127.0.0.1" || got[0].port != 8080 || got[0].inode != 11111 {
		t.Fatalf("unexpected first listener: %+v", got[0])
	}
	if got[1].addr.String() != "0.0.0.0" || got[1].port != 80 || got[1].family != "ipv4" {
		t.Fatalf("unexpected second listener: %+v", got[1])
	}
}

func TestCollectListenersWithProcessOwner(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "/proc/net/tcp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 23456 1 0000000000000000 100 0 0 10 0
`, 0o600)
	writeRootFile(t, root, "/proc/net/tcp6", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 34567 1 0000000000000000 100 0 0 10 0
`, 0o600)
	writeRootFile(t, root, "/proc/4242/comm", "nginx\n", 0o600)
	fdDir := filepath.Join(root, "proc", "4242", "fd")
	if err := os.MkdirAll(fdDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[12345]", filepath.Join(fdDir, "5")); err != nil {
		t.Fatal(err)
	}
	// Directory entries that are not PIDs or not sockets must be ignored.
	writeRootFile(t, root, "/proc/sys/kernel/hostname", "x\n", 0o600)
	if err := os.Symlink("pipe:[1]", filepath.Join(fdDir, "6")); err != nil {
		t.Fatal(err)
	}

	got := collectListeners(root)
	if len(got) != 3 {
		t.Fatalf("got %d listeners, want 3: %+v", len(got), got)
	}
	if got[0].Port != 80 || got[0].Process != "nginx" || got[0].PID != 4242 || got[0].Scope != "public" {
		t.Fatalf("unexpected port 80 listener: %+v", got[0])
	}
	if got[1].Port != 443 || got[1].Family != "ipv6" || got[1].Scope != "public" {
		t.Fatalf("unexpected port 443 listener: %+v", got[1])
	}
	if got[2].Port != 5432 || got[2].Scope != "loopback" {
		t.Fatalf("unexpected port 5432 listener: %+v", got[2])
	}
}

func TestParseProcNetEmpty(t *testing.T) {
	if got := parseProcNet("", "tcp"); len(got) != 0 {
		t.Fatalf("expected none, got %+v", got)
	}
	if got := parseProcNet("  sl local rem st\n", "tcp"); len(got) != 0 {
		t.Fatalf("expected none, got %+v", got)
	}
}
