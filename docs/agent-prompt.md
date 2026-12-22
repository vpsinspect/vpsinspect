# Copy-paste AI-agent audit prompt

Use this prompt with an AI coding/ops agent that has shell access to the VPS you want to audit. Replace `TARGET` with `this host` or the SSH hostname if the agent connects remotely. The prompt is read-only: it forbids installs, edits, reloads, restarts, and outbound network probes.

- Preferred path: install a trusted `vpsinspect` release binary beforehand, then let the agent run it and interpret the JSON.
- Fallback path: the prompt includes read-only manual commands for each item if the binary is not available.

Checklist items **1, 2, 4, 5, 6, and 7** are in scope. Item 3 (restricting/closing SSH port 22) is intentionally excluded.

````text
You are performing a read-only security audit of a Linux VPS (TARGET) against the checklist below. Your job is to gather evidence, classify each item honestly, and report findings and remediation advice. Do not change the system.

## Scope

Audit these six checklist items:

1. Origin web access is Cloudflare-only (ports 80/443 allowed only from Cloudflare, or Cloudflare Tunnel/cloudflared is used and 80/443 are closed to the public internet).
2. Inbound traffic is default-deny with a firewall on both IPv4 and IPv6; prefer the hosting provider's firewall, and remember Docker-published ports bypass UFW/host-input rules.
4. SSH password authentication is disabled and public-key authentication is in use.
5. Direct root SSH login is disabled and a separate non-root sudo-capable login user exists.
6. Databases, caches (for example Redis/Memcached), and admin panels are not reachable from the public internet.
7. Automatic security updates are enabled for operating system packages.

Item 3 (restricting or closing port 22) is OUT OF SCOPE. Do not audit or recommend it as part of this checklist.

## Hard rules (read-only, zero network)

- Do not create, edit, move, or delete files on the server (including temporary output files); do not install or upgrade packages; do not change users, sudoers, SSH config, firewall rules, sysctl, services, timers, or containers.
- Do not start, stop, restart, reload, enable, disable, mask, pull, build, run, or exec services or containers.
- Do not make outbound network calls from the VPS (no curl, wget, dig, nslookup, host, ping, nc, ssh, package downloads, Cloudflare API, or web requests). Use local files and read-only local commands only.
- Do not read or print private keys, tokens, environment files, cloud credentials, database contents, or other secrets. Public keys and counts are fine. Redact any accidental sensitive value from your report.
- Use `sudo -n` only for read-only inspection when passwordless sudo is available. Never prompt for a password, change sudoers, or attempt privilege escalation. If a file or command cannot be read with your privileges, record `SKIPPED_PRIVILEGE` or `UNKNOWN`; never guess.
- Prefer an existing trusted `vpsinspect` binary if it is already installed or provided to you. Do NOT download, install, or build it. If it is unavailable, use the manual read-only checks below.
- If you run `vpsinspect`, note that it is read-only and makes no network calls. Run it as root if possible (`sudo -n vpsinspect --json`) and also as the current non-root user (`vpsinspect --json`) to expose privilege-limited checks. Capture the JSON output from stdout in your context and use its checks as evidence, but still apply the reporting rules below.
- Do not perform remediation. Report commands as suggestions only; do not execute them.

## Procedure

1. Identify the host read-only: `cat /etc/os-release`, `uname -r`, `hostname`, `id`.
2. If `vpsinspect` is available, run it as described above and inspect the JSON output from stdout without writing files on the server.
3. Independently verify or fill gaps with these read-only commands (skip any that are unavailable; record why):
   - Firewall:
     - UFW: read `/etc/ufw/ufw.conf`, `/etc/default/ufw`, `/etc/ufw/user.rules`, and `/etc/ufw/user6.rules` (use `sudo -n` if needed). Confirm `ENABLED=yes`, default input policy, and `IPV6=yes`/IPv6 rules. Treat Docker-published ports as bypassing UFW unless explicit DOCKER-USER filtering exists; do not assume provider firewall rules.
     - nftables: `sudo -n nft -j list ruleset` and inspect the input hook chains for both IPv4 and IPv6, default drop/reject policy, and rules.
     - firewalld: `sudo -n firewall-cmd --state`, `--get-default-zone`, `--zone=<default-zone> --list-all`, and `--get-active-zones`. Note other active zones, rich rules, sources, or unknown services that you cannot evaluate.
     - Other backends (legacy iptables, cloud-only firewalls): mark `UNKNOWN` or explain the gap.
   - Web / Cloudflare:
     - Check public listeners on ports 80/443 with `sudo -n ss -lntp` (or `ss -lntp`).
     - Check whether a `cloudflared` process is running (`pgrep -a cloudflared`) and whether a service unit exists.
     - Check whether 80/443 are blocked for arbitrary public sources and allowed only from Cloudflare IPv4/IPv6 ranges (or closed entirely). Docker publishes on 0.0.0.0/:: for 80/443 defeat host firewall filtering.
     - Do not test reachability from the internet and do not query DNS or Cloudflare APIs. Report proxy/TLS/Authenticated Origin Pulls/external reachability as requiring external verification.
   - SSH:
     - Preferred: `sudo -n sshd -T` and inspect `passwordauthentication`, `kbdinteractiveauthentication`, `permitrootlogin`, `pubkeyauthentication`, `permitemptypasswords`, `authenticationmethods`, and `authorizedkeysfile`.
     - If `sshd -T` is unavailable, read `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/*.conf` in OpenSSH first-match-wins order, including `Include` directives and the legacy `ChallengeResponseAuthentication` alias. Remember defaults: `PasswordAuthentication yes`, `PermitRootLogin prohibit-password`, `KbdInteractiveAuthentication yes`.
     - Inspect `authorized_keys` locations for non-root login users and root (count valid keys only; check `~/.ssh` is not group/world-writable and `authorized_keys` is owned by the user and not group/world-writable). Do not print private keys.
   - Accounts:
     - Read `/etc/passwd`, `/etc/group` (sudo/wheel groups), `/etc/sudoers`, and `/etc/sudoers.d/*` as root to identify non-root login users with sudo rights. Do not confuse system accounts (`nologin`/`false` shells, UID 0 only root) with login users.
   - Sensitive services:
     - From `sudo -n ss -lntup`, identify listeners bound to `0.0.0.0`, `::`, or a public IP on sensitive ports or owned by database/cache/admin processes. Sensitive ports include 2375/2376 (Docker API), 3306 (MySQL/MariaDB), 5432 (PostgreSQL), 6379 (Redis), 27017 (MongoDB), 9200/9300 (Elasticsearch/OpenSearch), 11211 (Memcached), 8200 (Vault), 8500 (Consul), 6443/10250 (Kubernetes), 5672/15672 (RabbitMQ), 5984 (CouchDB), 9042 (Cassandra), 9090 (Prometheus), 11434 (Ollama), 8123 (ClickHouse), and admin panels such as Portainer, Coolify, Dokploy, CapRover, phpMyAdmin, Adminer, Grafana, Jenkins, MinIO, Proxmox.
     - Read-only Docker checks if Docker is present: `sudo -n docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}'` and, if needed, filtered `docker inspect` for published port bindings only (never dump container environment variables). Docker-published public sensitive ports bypass host-input firewall rules. Rootless Docker, Podman, and containerd-only workloads may not be visible; state that limitation.
     - If a sensitive service is bound publicly but blocked by the host firewall, say so, and note that loopback/private binding is still safer.
   - Updates:
     - Debian/Ubuntu: inspect `/etc/apt/apt.conf.d/20auto-upgrades` and `50unattended-upgrades` (or other files in `apt.conf.d`) for `APT::Periodic::Update-Package-Lists "1"`, `APT::Periodic::Unattended-Upgrade "1"`, and enabled security origins. Check timer state with `systemctl is-enabled apt-daily.timer apt-daily-upgrade.timer` and `systemctl list-timers`.
     - RHEL family: inspect `/etc/dnf/automatic.conf` for `upgrade_type` (`security`, or `default`/empty with a note that it includes non-security updates) and `apply_updates = yes`; check the `dnf-automatic.timer` state.
     - Check whether `/run/reboot-required` exists. Note that OS package auto-updates do not cover Docker images, language packages, or automatic reboots.

## Scoring and status rules

Use exactly one status per check/rule:
- `PASS`: directly verified as compliant from read evidence.
- `WARN`: partially compliant, defense-in-depth gap, or a restricted-but-not-disabled setting.
- `FAIL`: directly verified as non-compliant.
- `NOT_APPLICABLE`: control does not apply (for example Docker check with no Docker detected, or web check with no public HTTP/HTTPS listeners and no tunnel).
- `SKIPPED_PRIVILEGE`: relevant data exists but is unreadable without root/privileges.
- `UNKNOWN`: could not be determined, unsupported backend, or incomplete visibility.

Never convert missing/unreadable evidence into `PASS`. Exclude `NOT_APPLICABLE`, `SKIPPED_PRIVILEGE`, and `UNKNOWN` from the score denominator, and clearly state that skipped/unknown checks are not verified. Score each evaluated check by weight: PASS = full, WARN = half, FAIL = zero. Weights from vpsinspect: VPS-WEB-001 10, VPS-FW-001 15, VPS-FW-002 10, VPS-SSH-001 10, VPS-SSH-002 15, VPS-SSH-003 10, VPS-ACC-001 10, VPS-SVC-001 15, VPS-UPD-001 10, VPS-DRK-001 10. Caps: public sensitive-service exposure caps at 49; failing both SSH password auth and root login caps at 65; any skipped/unknown caps at 89. Grades: A >= 90, B >= 80, C >= 70, D >= 60, F < 60; if nothing is applicable/evaluable, grade is N/A.

## Required report format

1. **Summary**: host/OS, audit date, whether root data was available, score/grade and counts (if using vpsinspect), and the 3-5 most important risks.
2. **Checklist results table** with columns: Checklist item | Rule ID(s) | Status | Evidence (specific file/command and observed value) | Recommendation. Cover every rule:
   - Item 1: VPS-WEB-001
   - Item 2: VPS-FW-001, VPS-FW-002
   - Item 4: VPS-SSH-001, VPS-SSH-002
   - Item 5: VPS-SSH-003, VPS-ACC-001
   - Item 6: VPS-SVC-001
   - Item 7: VPS-UPD-001
3. **Not verified / external checks**: explicitly list provider-level firewall rules (IPv4 and IPv6), Cloudflare proxy/DNS/TLS/Authenticated Origin Pulls, real external internet reachability, container image/language package updates, and anything that was unreadable or unsupported.
4. **Prioritized remediation plan**: concrete suggestions only, ordered by risk, including validation steps and lockout-avoidance advice. Do not execute them. Note item 3 is out of scope.
5. **Read-only attestation**: state whether any commands attempted changes and whether any outbound network requests were made (the correct answer should be none); if you could not comply with a rule, disclose exactly what happened.

Be concise, evidence-based, and explicit about uncertainty. Do not invent configuration values or claim provider/Cloudflare state that cannot be seen from inside the VPS.
````
