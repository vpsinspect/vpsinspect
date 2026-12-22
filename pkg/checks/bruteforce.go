package checks

import "github.com/vpsinspect/vpsinspect/pkg/facts"

func runBruteforceProtection(f facts.Facts) Result {
	if !f.Bruteforce.Fail2banInstalled {
		return result(StatusFail,
			"fail2ban is not installed.",
			"Install fail2ban and enable an sshd jail, or use CrowdSec with equivalent SSH protection.",
			"no fail2ban-client on PATH")
	}
	if !f.Bruteforce.Fail2banActive {
		return result(StatusFail,
			"fail2ban is installed but not active.",
			"Run: systemctl enable --now fail2ban",
			"systemctl is-active fail2ban != active")
	}
	if !f.Bruteforce.SSHDJailEnabled {
		ev := append([]string{}, f.Bruteforce.Notes...)
		if len(ev) == 0 {
			ev = append(ev, "sshd jail not reported enabled")
		}
		return result(StatusWarn,
			"fail2ban is running, but an SSH jail could not be confirmed.",
			"Enable [sshd] in /etc/fail2ban/jail.local (or jail.d) and run fail2ban-client status sshd.",
			ev...)
	}
	return result(StatusPass,
		"fail2ban is active with an SSH jail enabled.",
		"Keep jail tuning conservative on small VPSes; monitor /var/log/fail2ban.log after changes.",
		"fail2ban active; sshd jail enabled")
}