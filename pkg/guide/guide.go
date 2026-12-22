// Package guide turns audit results into a prioritized hardening playbook.
package guide

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

// Risk describes how likely a change is to break access or apps.
type Risk string

const (
	RiskSafe       Risk = "Safe"
	RiskModerate   Risk = "Moderate"
	RiskDisruptive Risk = "Disruptive"
)

// Step is one actionable hardening item in priority order.
type Step struct {
	Priority int    `json:"priority"`
	RuleIDs  []string `json:"rule_ids,omitempty"`
	Risk     Risk   `json:"risk"`
	Title    string `json:"title"`
	Why      string `json:"why"`
	Do       []string `json:"do"`
	Verify   []string `json:"verify,omitempty"`
	Automate string `json:"automate,omitempty"` // securemyvps rule hook when available
}

// Report is the full guide for one host.
type Report struct {
	Score       int           `json:"score"`
	Grade       string        `json:"grade"`
	NeedsAction []Step        `json:"needs_action"`
	Baseline    []Step        `json:"baseline"`
	External    []string      `json:"external_checks"`
}

func needsWork(status checks.Status) bool {
	switch status {
	case checks.StatusFail, checks.StatusWarn, checks.StatusSkippedPrivilege, checks.StatusUnknown:
		return true
	default:
		return false
	}
}

func byID(results []checks.Result) map[string]checks.Result {
	m := make(map[string]checks.Result, len(results))
	for _, r := range results {
		m[r.ID] = r
	}
	return m
}

// Build creates a prioritized playbook from facts and check results.
func Build(f facts.Facts, results []checks.Result, summary checks.Summary) Report {
	rep := Report{
		Score: summary.Score,
		Grade: summary.Grade,
		External: []string{
			"Hosting-provider firewall (Hetzner, AWS, DigitalOcean, etc.) for IPv4 and IPv6 — not visible from inside the VPS unless you add a read-only API token.",
			"Cloudflare DNS/proxy, TLS mode, and Authenticated Origin Pulls — verify in the Cloudflare dashboard.",
			"Real internet reachability (can someone hit your origin IP directly?) — needs an external port scan or probe.",
			"Container image and language-package updates — not covered by OS unattended-upgrades.",
		},
	}
	idx := byID(results)

	add := func(s Step) {
		rep.NeedsAction = append(rep.NeedsAction, s)
	}

	pri := 10
	if r, ok := idx["VPS-SSH-001"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-SSH-001"}, Risk: RiskDisruptive,
			Title: "Install SSH keys for your login user before turning passwords off",
			Why:   "Without a working key, disabling password auth locks you out.",
			Do: []string{
				"On your laptop: ssh-keygen -t ed25519 -a 64 -f ~/.ssh/id_ed25519_vps (or use an existing ed25519 key).",
				"Copy the public key to the server: ssh-copy-id -i ~/.ssh/id_ed25519_vps.pub USER@HOST",
				"Open a second SSH session with the key and confirm login works before changing sshd.",
			},
			Verify:   []string{"ssh -i ~/.ssh/id_ed25519_vps USER@HOST 'echo ok'", "grep -c '^ssh-' ~USER/.ssh/authorized_keys"},
			Automate: "VPS-SSH-001",
		})
		pri += 10
	}

	if r, ok := idx["VPS-SSH-002"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-SSH-002"}, Risk: RiskDisruptive,
			Title: "Disable SSH password and keyboard-interactive login",
			Why:     r.Summary,
			Do: []string{
				"Create /etc/ssh/sshd_config.d/00-securemyvps.conf with:",
				"  PasswordAuthentication no",
				"  KbdInteractiveAuthentication no",
				"  PubkeyAuthentication yes",
				"Run: sshd -t && systemctl reload ssh (or sshd on RHEL).",
				"Keep this session open; test a new key-only login in another terminal.",
			},
			Verify:   []string{"sshd -T | grep -E 'passwordauthentication|kbdinteractiveauthentication'"},
			Automate: "VPS-SSH-002",
		})
		pri += 10
	}

	if r, ok := idx["VPS-SSH-003"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-SSH-003"}, Risk: RiskDisruptive,
			Title: "Disable direct root SSH login",
			Why:     r.Summary,
			Do: []string{
				"Add to /etc/ssh/sshd_config.d/00-securemyvps.conf: PermitRootLogin no",
				"Confirm a non-root sudo user exists and can ssh with a key.",
				"Run: sshd -t && systemctl reload ssh",
			},
			Verify:   []string{"sshd -T | grep permitrootlogin"},
			Automate: "VPS-SSH-003",
		})
		pri += 10
	}

	if r, ok := idx["VPS-ACC-001"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-ACC-001"}, Risk: RiskDisruptive,
			Title: "Create a non-root sudo user (do not use root for daily SSH)",
			Why:     r.Summary,
			Do: []string{
				"adduser --disabled-password --gecos \"\" deploy",
				"usermod -aG sudo deploy   # Debian/Ubuntu — use wheel on RHEL",
				"Install your SSH public key into /home/deploy/.ssh/authorized_keys",
				"Test: ssh deploy@HOST sudo -n true",
			},
			Verify:   []string{"getent group sudo", "id deploy"},
			Automate: "VPS-ACC-001",
		})
		pri += 10
	}

	if r, ok := idx["VPS-UPD-001"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-UPD-001"}, Risk: RiskSafe,
			Title: "Enable automatic OS security updates",
			Why:     r.Summary,
			Do: []string{
				"Debian/Ubuntu: apt install unattended-upgrades",
				"Ensure /etc/apt/apt.conf.d/20auto-upgrades enables periodic update and unattended-upgrade.",
				"Ensure /etc/apt/apt.conf.d/50unattended-upgrades allows security origins.",
				"systemctl enable --now apt-daily.timer apt-daily-upgrade.timer",
			},
			Verify:   []string{"systemctl is-enabled apt-daily-upgrade.timer", "grep Unattended-Upgrade /etc/apt/apt.conf.d/20auto-upgrades"},
			Automate: "VPS-UPD-001",
		})
		pri += 10
	}

	if r, ok := idx["VPS-FW-001"]; ok && needsWork(r.Status) {
		backend := f.Firewall.Backend
		if backend == "" {
			backend = "host firewall (ufw, nftables, or firewalld)"
		}
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-FW-001"}, Risk: RiskDisruptive,
			Title: "Default-deny inbound firewall (IPv4 and IPv6)",
			Why:     r.Summary,
			Do: []string{
				fmt.Sprintf("Prefer your cloud provider firewall first, then %s on the box.", backend),
				"Before enabling deny: allow your SSH port from Tailscale (100.64.0.0/10) or your admin IP.",
				"UFW example: ufw default deny incoming && ufw default allow outgoing && ufw allow OpenSSH && ufw enable",
				"Enable IPv6 parity (ufw: IPV6=yes in /etc/default/ufw).",
			},
			Verify:   []string{"ufw status verbose", "or: nft list ruleset", "or: firewall-cmd --list-all"},
			Automate: "VPS-FW-001",
		})
		pri += 10
	}

	if r, ok := idx["VPS-BF-001"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-BF-001"}, Risk: RiskSafe,
			Title: "Enable fail2ban (or CrowdSec) for SSH",
			Why:     r.Summary,
			Do: []string{
				"Install: apt install fail2ban",
				"Enable sshd jail in /etc/fail2ban/jail.local",
				"systemctl enable --now fail2ban",
			},
			Verify: []string{"fail2ban-client status sshd"},
		})
		pri += 10
	}

	if r, ok := idx["VPS-DRF-001"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-DRF-001"}, Risk: RiskModerate,
			Title: "Review attack-surface drift or refresh baseline",
			Why:     r.Summary,
			Do: []string{
				"Run: sudo vpsinspect baseline diff",
				"If changes are intentional: sudo vpsinspect baseline save",
			},
			Verify: []string{"sudo vpsinspect baseline diff"},
		})
		pri += 10
	}

	if r, ok := idx["VPS-DRK-001"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-DRK-001"}, Risk: RiskModerate,
			Title: "Remove Docker host-escape settings from running containers",
			Why:     r.Summary,
			Do: []string{
				"Never mount /var/run/docker.sock into app containers (Portainer is an exception — restrict who can reach it).",
				"Drop --privileged and host network mode unless a workload truly needs them.",
				"Recreate containers from updated compose files, then verify with docker ps.",
			},
			Verify: []string{"docker ps --format 'table {{.Names}}\t{{.Status}}'", "re-run vpsinspect"},
		})
		pri += 10
	}

	if r, ok := idx["VPS-FW-002"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-FW-002"}, Risk: RiskModerate,
			Title: "Stop Docker from publishing ports on the public internet",
			Why:     r.Summary,
			Do: []string{
				"Bind app containers to 127.0.0.1 or a private Docker network; put nginx/caddy/traefik or Cloudflare Tunnel in front.",
				"Remove -p 0.0.0.0:80:80 / -p 0.0.0.0:443:443 from compose files unless you intend public exposure.",
				"If you must publish: add DOCKER-USER iptables/nft rules or restrict in the provider firewall.",
			},
			Verify:   []string{"docker ps --format '{{.Names}} {{.Ports}}'", "ss -lntp | grep -E ':80|:443'"},
			Automate: "VPS-FW-002,VPS-WEB-001",
		})
		pri += 10
	}

	if r, ok := idx["VPS-SVC-001"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-SVC-001"}, Risk: RiskModerate,
			Title: "Bind databases, Redis, and admin panels to localhost or a private network",
			Why:     r.Summary,
			Do: []string{
				"Change bind addresses from 0.0.0.0/:: to 127.0.0.1 or the Docker bridge only.",
				"Remove public firewall allows for 3306, 5432, 6379, 27017, 9200, and admin UIs (Portainer, Grafana, etc.).",
			},
			Verify:   []string{"ss -lntp | grep -E '3306|5432|6379|27017|9200|9090'"},
			Automate: "VPS-SVC-001",
		})
		pri += 10
	}

	if r, ok := idx["VPS-WEB-001"]; ok && needsWork(r.Status) {
		add(Step{
			Priority: pri, RuleIDs: []string{"VPS-WEB-001"}, Risk: RiskDisruptive,
			Title: "Put HTTP/HTTPS behind Cloudflare (Tunnel or allowlist-only origin)",
			Why:     r.Summary,
			Do: []string{
				"Preferred: install cloudflared, create a Cloudflare Tunnel, point DNS to the tunnel — close public 80/443.",
				"Alternative: allow inbound 80/443 only from Cloudflare IP ranges on provider + host firewall.",
				"Enable Authenticated Origin Pulls so direct IP hits cannot impersonate your site.",
			},
			Verify:   []string{"pgrep -a cloudflared", "ss -lntp | grep -E ':80|:443'"},
			Automate: "VPS-WEB-001,VPS-FW-002",
		})
	}

	sort.Slice(rep.NeedsAction, func(i, j int) bool {
		return rep.NeedsAction[i].Priority < rep.NeedsAction[j].Priority
	})

	rep.Baseline = baselineSteps(f)
	return rep
}

func baselineSteps(f facts.Facts) []Step {
	steps := []Step{
		{
			Priority: 100, Risk: RiskModerate,
			Title: "Use Tailscale for SSH instead of a public port 22",
			Why:   "Private WireGuard mesh cuts SSH exposure; works through NAT without opening 22 to the world.",
			Do: []string{
				"curl -fsSL https://tailscale.com/install.sh | sh",
				"tailscale up --ssh",
				"Restrict SSH in ufw to tailscale0: ufw allow in on tailscale0 to any port 22 proto tcp",
				"Optionally block public 22 at the provider firewall after confirming tailscale ssh works.",
			},
			Verify: []string{"tailscale status", "tailscale ping <peer>"},
		},
		{
			Priority: 110, Risk: RiskSafe,
			Title: "Modern SSH algorithms (post-quantum hybrid key exchange on OpenSSH 9+)",
			Why:   "Hardens crypto without changing who can log in; requires recent OpenSSH on server and client.",
			Do: []string{
				"Add to /etc/ssh/sshd_config.d/00-securemyvps.conf (when both sides support them):",
				"  KexAlgorithms curve25519-sha256,sntrup761x25519-sha512@openssh.com",
				"  Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
				"  MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com",
				"Run sshd -t before reload; keep a fallback session open.",
			},
			Verify: []string{"ssh -Q kex | grep sntrup761", "sshd -T | grep kexalgorithms"},
			Automate: "VPS-SSH-CRYPTO",
		},
		{
			Priority: 120, Risk: RiskSafe,
			Title: "Snapshot the VPS before disruptive changes",
			Why:   "Provider snapshots are the fastest rollback if SSH or firewall rules go wrong.",
			Do: []string{
				"Create a manual snapshot in Hetzner/AWS/DO/etc. before firewall or SSH changes.",
				"securemyvps apply also stores file backups under /var/lib/securemyvps/backups/.",
			},
		},
	}
	if !f.Host.Root {
		steps = append(steps, Step{
			Priority: 5, Risk: RiskSafe,
			Title: "Re-run the audit as root for complete results",
			Why:   "Several checks need root to read firewall rules, Docker, and sshd -T.",
			Do:    []string{"sudo vpsinspect", "sudo securemyvps plan"},
		})
	}
	sort.Slice(steps, func(i, j int) bool { return steps[i].Priority < steps[j].Priority })
	return steps
}

// FormatText renders the guide for terminal output.
func FormatText(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Hardening guide (audit score %d/100, grade %s)\n\n", rep.Score, rep.Grade)

	if len(rep.NeedsAction) == 0 {
		b.WriteString("No failed checks — your VPS already passes the baseline audit.\n")
		b.WriteString("Consider the optional baseline steps below (Tailscale, crypto, provider firewall).\n\n")
	} else {
		b.WriteString("Fix these first (ordered by risk — disruptive SSH/firewall last among failures):\n\n")
		for i, s := range rep.NeedsAction {
			fmt.Fprintf(&b, "%d) [%s] %s\n", i+1, s.Risk, s.Title)
			if s.Why != "" {
				fmt.Fprintf(&b, "   Why: %s\n", s.Why)
			}
			for _, line := range s.Do {
				fmt.Fprintf(&b, "   • %s\n", line)
			}
			for _, line := range s.Verify {
				fmt.Fprintf(&b, "   ✓ verify: %s\n", line)
			}
			if s.Automate != "" {
				fmt.Fprintf(&b, "   → automate: securemyvps apply --only %s\n", strings.Join(s.RuleIDs, ","))
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("Recommended baseline (even at grade A):\n\n")
	for i, s := range rep.Baseline {
		fmt.Fprintf(&b, "B%d) [%s] %s\n", i+1, s.Risk, s.Title)
		for _, line := range s.Do {
			fmt.Fprintf(&b, "   • %s\n", line)
		}
		b.WriteString("\n")
	}

	b.WriteString("Verify outside the VPS:\n")
	for _, line := range rep.External {
		fmt.Fprintf(&b, "   • %s\n", line)
	}
	b.WriteString("\nOne-command flow: curl -fsSL …/harden.sh | sudo bash -s -- plan\n")
	b.WriteString("Apply safe fixes only: … | sudo bash -s -- apply --risk safe --yes\n")
	return b.String()
}