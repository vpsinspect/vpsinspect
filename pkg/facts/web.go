package facts

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// WebFacts records locally visible evidence of a Cloudflare Tunnel process.
type WebFacts struct {
	CloudflaredInstalled bool `json:"cloudflared_installed"`
	CloudflaredRunning   bool `json:"cloudflared_running"`
}

func detectCloudflared(root string) WebFacts {
	var out WebFacts
	for _, p := range []string{
		"/usr/local/bin/cloudflared", "/usr/bin/cloudflared", "/bin/cloudflared",
		"/etc/systemd/system/cloudflared.service",
		"/lib/systemd/system/cloudflared.service",
		"/usr/lib/systemd/system/cloudflared.service",
	} {
		if st, err := os.Stat(rootJoin(root, p)); err == nil && !st.IsDir() {
			out.CloudflaredInstalled = true
			break
		}
	}
	procDir := rootJoin(root, "/proc")
	entries, err := os.ReadDir(procDir)
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if _, err := strconv.Atoi(e.Name()); err != nil {
				continue
			}
			comm, err := os.ReadFile(filepath.Join(procDir, e.Name(), "comm")) //nolint:gosec // enumerated /proc/<pid>/comm
			if err != nil {
				continue
			}
			if strings.TrimSpace(string(comm)) == "cloudflared" {
				out.CloudflaredRunning = true
				out.CloudflaredInstalled = true
				break
			}
		}
	}
	return out
}
