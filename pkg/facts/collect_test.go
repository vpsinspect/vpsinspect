package facts

import (
	"runtime"
	"testing"
)

func TestCollectFromRootMinimalFixture(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "/etc/os-release", "PRETTY_NAME=\"Fixture Linux\"\nID=ubuntu\nID_LIKE=debian\n", 0o644)
	writeRootFile(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n", 0o644)
	writeRootFile(t, root, "/etc/group", "root:x:0:\n", 0o644)
	writeRootFile(t, root, "/etc/ssh/sshd_config", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n", 0o600)
	writeRootFile(t, root, "/proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n", 0o600)
	f, err := collectFromRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if f.OS.ID != "ubuntu" || f.OS.PrettyName != "Fixture Linux" {
		t.Fatalf("os facts: %+v", f.OS)
	}
	if f.Host.EffectiveUID != 0 && f.Host.Root {
		t.Fatalf("host facts inconsistent: %+v", f.Host)
	}
	if !f.SSH.Available || f.SSH.Source != "config-files" {
		t.Fatalf("ssh facts: %+v", f.SSH)
	}
	if f.Firewall.Status != FirewallInactive || f.Docker.Present || len(f.Listeners) != 0 {
		t.Fatalf("network facts: %+v %+v %+v", f.Firewall, f.Docker, f.Listeners)
	}
	if f.Updates.Manager != "apt" {
		t.Fatalf("updates facts: %+v", f.Updates)
	}
}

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
