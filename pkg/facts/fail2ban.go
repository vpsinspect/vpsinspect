package facts

import (
	"os"
	"os/exec"
	"strings"
)

// BruteforceFacts summarizes SSH brute-force protection.
type BruteforceFacts struct {
	Fail2banInstalled bool   `json:"fail2ban_installed"`
	Fail2banActive    bool   `json:"fail2ban_active"`
	SSHDJailEnabled   bool   `json:"sshd_jail_enabled"`
	Notes             []string `json:"notes,omitempty"`
}

func collectBruteforce(root string) BruteforceFacts {
	out := BruteforceFacts{}
	if root != "/" {
		out.Notes = append(out.Notes, "bruteforce checks require live system paths")
		return out
	}
	if _, err := exec.LookPath("fail2ban-client"); err == nil {
		out.Fail2banInstalled = true
	} else if _, err := os.Stat("/usr/sbin/fail2ban-client"); err == nil {
		out.Fail2banInstalled = true
	}
	if !out.Fail2banInstalled {
		return out
	}
	active, _ := exec.Command("systemctl", "is-active", "fail2ban").Output() //nolint:gosec // read-only probe
	out.Fail2banActive = strings.TrimSpace(string(active)) == "active"
	if !out.Fail2banActive {
		return out
	}
	status, err := exec.Command("fail2ban-client", "status", "sshd").Output() //nolint:gosec // read-only probe
	if err != nil {
		// Some installs name the jail "ssh".
		status, err = exec.Command("fail2ban-client", "status", "ssh").Output() //nolint:gosec // read-only probe
	}
	if err != nil {
		out.Notes = append(out.Notes, "fail2ban is active but sshd jail status could not be read")
		return out
	}
	text := string(status)
	out.SSHDJailEnabled = strings.Contains(text, "Status for the jail") &&
		(strings.Contains(text, "sshd") || strings.Contains(text, "ssh"))
	return out
}