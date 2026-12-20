package facts

import "testing"

func TestDetectCloudflared(t *testing.T) {
	root := t.TempDir()
	if f := detectCloudflared(root); f.CloudflaredInstalled || f.CloudflaredRunning {
		t.Fatalf("empty root: %+v", f)
	}
	writeRootFile(t, root, "/etc/systemd/system/cloudflared.service", "[Service]\nExecStart=/usr/bin/cloudflared tunnel run\n", 0o644)
	f := detectCloudflared(root)
	if !f.CloudflaredInstalled || f.CloudflaredRunning {
		t.Fatalf("service file only: %+v", f)
	}
	writeRootFile(t, root, "/proc/777/comm", "cloudflared\n", 0o600)
	f = detectCloudflared(root)
	if !f.CloudflaredInstalled || !f.CloudflaredRunning {
		t.Fatalf("running cloudflared: %+v", f)
	}
}
