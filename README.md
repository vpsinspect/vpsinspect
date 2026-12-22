# vpsinspect

**Read-only** Linux VPS security audit: collect local facts, score a focused hardening checklist, and print a report or JSON. No firewall changes, no SSH edits, no outbound network calls.

| | |
|---|---|
| **You want…** | **Use…** |
| Inspect and score a server | This repo (`vpsinspect` / `audit.sh`) |
| Step-by-step fixes after an audit | `vpsinspect --guide` or [`securemyvps`](https://github.com/securemyvps/securemyvps) |
| Apply safe automated remediations | [`securemyvps`](https://github.com/securemyvps/securemyvps) (`plan` / `apply`) |

- **Module path:** `github.com/vpsinspect/vpsinspect` (`go get …@v0.1.3`; release tag **v0.1.1** is canonical for downloads)
- **License:** MIT
- **Status:** v0.1 — read-only checks for checklist items **1, 2, 4, 5, 6, and 7**. Item 3 (restricting/closing port 22) is intentionally out of scope.

## Typical workflow

```text
  ┌─────────────────────┐         ┌──────────────────────┐
  │  vpsinspect (here)  │  guide  │  securemyvps         │
  │  audit + score      │ ──────► │  plan / apply / undo │
  │  never mutates host │         │  optional automation │
  └─────────────────────┘         └──────────────────────┘
```

1. Run a **read-only audit** on the VPS (`audit.sh` or the release binary).
2. Read the **hardening guide** (`--guide` / `--guide-only`) for ordered manual steps and verify commands.
3. When you are ready to automate, use **securemyvps** on the same host (it reuses these checks in-process).

## What this audit pack covers

| Checklist item | Rule ID(s) | Weight | What is checked |
|---|---|---:|---|
| **1.** Cloudflare-only origin on 80/443 (or Tunnel with ports closed) | `VPS-WEB-001` | 10 | Public listeners on 80/443 must be absent (Tunnel) or unreachable from arbitrary public source addresses according to the host firewall; Docker-published public 80/443 fails because Docker bypasses host-input rules. Also reports whether `cloudflared` is running. |
| **2.** Default-deny inbound firewall, provider firewall preferred, IPv4/IPv6 parity, Docker bypass | `VPS-FW-001` | 15 | An active supported host firewall must default-deny inbound on **both** IPv4 and IPv6. |
| | `VPS-FW-002` | 10 | Running Docker containers must not publish ports on public interfaces (`0.0.0.0`, `::`, or a public IP). Loopback-only publishes pass. |
| **4.** SSH password auth disabled, keys in use | `VPS-SSH-001` | 10 | `PubkeyAuthentication` is enabled and valid SSH public keys exist for a non-root login user; flags unreadable keys, insecure `~/.ssh`/`authorized_keys` permissions, and root-only keys. |
| | `VPS-SSH-002` | 15 | Effective `PasswordAuthentication no` and `KbdInteractiveAuthentication no`. Keyboard-interactive enabled or unknown produces `WARN`. |
| **5.** Direct root SSH disabled, separate sudo user | `VPS-SSH-003` | 10 | Effective `PermitRootLogin no`. `prohibit-password`/`without-password`/`forced-commands-only` produces `WARN`; `yes` fails. |
| | `VPS-ACC-001` | 10 | At least one non-root login account has sudo rights via the `sudo`/`wheel` group, `/etc/sudoers`, or `/etc/sudoers.d/*`. |
| **6.** DB/Redis/admin panels off the public internet | `VPS-SVC-001` | 15 | Public listeners (or Docker publishes) for common database/cache ports and admin-panel/database processes are absent, blocked by the host firewall, or not publicly reachable. Any verified public exposure fails and is marked `critical`. |
| **7.** Automatic security updates | `VPS-UPD-001` | 10 | `unattended-upgrades` (Debian/Ubuntu) or `dnf-automatic` (RHEL family) is configured for security updates and its systemd timer is enabled. Reports `/run/reboot-required` when present. |
| **Docker** Self-hosted stack hygiene | `VPS-DRK-001` | 10 | Running containers must not mount `docker.sock`, run `--privileged`, or use host networking. `docker.sock` exposures are marked critical for scoring caps. |
| **SSH brute-force** | `VPS-BF-001` | 10 | fail2ban (or equivalent) active with an SSH jail enabled. |
| **Drift** (optional) | `VPS-DRF-001` | 5 | After `sudo vpsinspect baseline save`, flags new public listeners or Docker publishes. |

JSON output also includes raw `facts` (OS, host, SSH, firewall, listeners, users, Docker, web, updates) so downstream tooling can inspect the evidence.

## Drift baseline (optional)

```bash
sudo vpsinspect baseline save    # after the server looks right
sudo vpsinspect baseline diff    # later: list what changed
```

## Hardening guide (no changes to the server)

After the audit, print a prioritized playbook (manual steps, verify commands, and pointers to `securemyvps` rules):

```bash
sudo ./vpsinspect --guide          # audit lines, then guide
sudo ./vpsinspect --guide-only     # guide only
```

The guide orders work by risk (disruptive SSH/firewall steps last) and calls out checks that need your cloud provider or Cloudflare console.

## One-command audit

On a Linux VPS (`amd64` or `arm64`), run the read-only audit as root:

```bash
curl -fsSL https://github.com/vpsinspect/vpsinspect/releases/latest/download/audit.sh | sudo bash
```

`audit.sh` is published as a versioned GitHub Release asset alongside the binaries. It downloads the matching binary for the host architecture, verifies its SHA-256 against the release's `SHA256SUMS.txt`, confirms the binary version matches the release tag, runs the audit, and removes the temporary download. If `cosign` is installed, it also verifies the keyless signature before running. Flags are passed through to `vpsinspect`, for example JSON output:

```bash
curl -fsSL https://github.com/vpsinspect/vpsinspect/releases/latest/download/audit.sh | sudo bash -s -- --json
```

Interactive terminals get a readable report with score bar, emoji check cards, a **priority action list**, a **copy-paste block for any LLM**, and a final **Start here (path to 100/100)** summary. Flags: `--plain` (legacy columns), `--no-color`, `--no-animate`.

## Build

**End users:** use the one-command audit above or download a [release binary](https://github.com/vpsinspect/vpsinspect/releases); no Go required.

**From source:** `make` runs `scripts/ensure-go.sh` first. If Go **1.26+** is not on your `PATH`, it downloads **1.26.12** into `.tools/go` (repo-local, no `sudo`).

```bash
make vendor build
./vpsinspect --version
./vpsinspect              # human-readable report
sudo ./vpsinspect --json  # full facts, checks, and summary as JSON
```

Needs `curl`, `tar`, and network on the **first** build only (to fetch the toolchain). The built binary has zero external Go dependencies and makes zero network calls.

## Usage

```bash
# Recommended: run as root so privileged files, Docker metadata, and `sshd -T` are visible.
sudo ./vpsinspect

# Machine-readable report (also works without root, with privilege-limited checks marked).
sudo ./vpsinspect --json > audit.json
./vpsinspect --json > audit-nonroot.json
```

- The audit is strictly **read-only**: it only reads local files and runs allowlisted read-only subprocesses (`sshd -T`, `nft -j list ruleset`, `firewall-cmd` query flags, `systemctl is-enabled`). It never writes files, changes services/firewall/users, or opens outbound sockets.
- Exit status is `0` when facts were collected and rendered, even if checks fail; non-zero is reserved for collection/encoding errors. Treat `summary` / the check statuses as the audit result, not the process exit code.
- `--no-color` is accepted; plain-text output is already uncoloured.
- `--json` emits `{ "tool", "version", "facts", "checks", "summary" }`. Every check includes `id`, `title`, `category`, `weight`, `status`, and `summary`; `evidence`, `recommendation`, and `critical` appear when non-empty.

### Statuses

| Status | Meaning |
|---|---|
| `PASS` | Verified compliant from local evidence. |
| `WARN` | Partially compliant, defense-in-depth gap, or restricted-but-not-disabled setting. |
| `FAIL` | Verified non-compliant. |
| `NOT_APPLICABLE` | Control does not apply to this host (for example no Docker, no public web listeners/tunnel). |
| `SKIPPED_PRIVILEGE` | Relevant data exists but is unreadable without root. |
| `UNKNOWN` | Unsupported backend, incomplete ruleset, or data that could not be read/parsed. |

### Scoring

- `PASS` earns full weight, `WARN` earns half weight, `FAIL` earns zero.
- `NOT_APPLICABLE`, `SKIPPED_PRIVILEGE`, and `UNKNOWN` are excluded from the denominator so missing data cannot inflate or deflate the evaluated score.
- Score caps:
  - **49** if a sensitive service is publicly exposed (`VPS-SVC-001` `critical` failure);
  - **65** if both SSH password authentication and root login fail (`VPS-SSH-002` + `VPS-SSH-003`);
  - **89** if any check is `SKIPPED_PRIVILEGE` or `UNKNOWN`, because the score covers only evaluated checks.
- Grades: `A >= 90`, `B >= 80`, `C >= 70`, `D >= 60`, `F < 60`; `N/A` when no check has applicable weight.

## Root vs non-root

Run as root for a complete audit. Without root, the tool stays honest instead of guessing:

- Unreadable UFW rules, `firewalld` configuration, Docker container state, or `authorized_keys` produce `SKIPPED_PRIVILEGE` (and can cap the score at 89).
- `sshd -T` is only attempted as root; otherwise the SSH config parser reads `/etc/ssh/sshd_config` and included drop-ins with first-match-wins semantics, ignoring `Match` blocks for the global view.
- Public listeners whose process owner is hidden and whose Docker metadata is unreadable cannot be fully evaluated and are reported as `SKIPPED_PRIVILEGE`/`UNKNOWN` when they affect a check.

## Supported backends and known limitations

- **Firewall backends:** UFW (reads `/etc/ufw/ufw.conf`, `/etc/default/ufw`, `user.rules`, `user6.rules`), nftables (`nft -j list ruleset`, common match/accept/drop/ct state/port set/range/address set expressions), and firewalld (`firewall-cmd --state/--get-default-zone/--list-all/--get-active-zones`). Legacy iptables rules and unsupported nftables/firewalld constructs produce `UNKNOWN` rather than an unsafe `PASS`. For firewalld, only the default zone is fully evaluated; other active zones, rich rules, source-based zones, and unknown services mark the ruleset incomplete.
- **Provider firewall:** cannot be seen from inside the VPS. The tool checks host-local evidence only; align provider firewall rules manually for both IPv4 and IPv6.
- **Cloudflare:** checks are host-local. `VPS-WEB-001` uses a representative arbitrary public source (TEST-NET `198.51.100.10` / `2001:db8::10`) and representative Cloudflare addresses against the parsed host firewall, and checks for a running `cloudflared`. It does **not** verify DNS proxying, TLS, Authenticated Origin Pulls, or real external reachability, and cannot prove every Cloudflare range is configured. The embedded Cloudflare origin IP snapshot was retrieved **2026-12-20**; the audit makes no network calls, so refresh the list with releases.
- **Docker:** reads `/etc/docker/daemon.json` for a custom `data-root` and reads container `config.v2.json`/`hostconfig.json` port bindings. Malformed, missing, or unresolved metadata marks Docker facts unreadable (`SKIPPED_PRIVILEGE`/`UNKNOWN`) instead of under-reporting. Rootless Docker, Podman, and containerd-only workloads are not inspected.
- **Sensitive services:** port/process heuristics cover common databases, caches, admin panels, and published Docker container ports; non-standard admin panels that do not match the known port/process list may be missed.
- **Updates:** covers OS package managers `apt` (unattended-upgrades) and `dnf` (dnf-automatic) only. Docker images, language packages, and automatic reboots are out of scope. RHEL-family `upgrade_type=default`/empty is accepted with a note because it includes security updates alongside other updates.

## AI-agent audit prompt

[docs/agent-prompt.md](docs/agent-prompt.md) contains a copy-paste, read-only audit prompt for AI agents with VPS shell access. It maps the six checklist items to rule IDs, forbids mutations and outbound network probes, includes fallback manual inspection commands if a `vpsinspect` binary is not already available, and requires honest `SKIPPED_PRIVILEGE`/`UNKNOWN` reporting plus external-verification notes.

## Tests

```bash
make test
CGO_ENABLED=0 go build -mod=vendor -o vpsinspect ./cmd/vpsinspect
VPSINSPECT_BIN=./vpsinspect bash test/integration/network_hermetic_test.sh
```

The integration test runs the binary in an isolated network namespace to prove it needs no outbound connectivity.

## Verify a release

Release assets include `SHA256SUMS.txt`, Cosign bundles, an SPDX SBOM, and GitHub build-provenance attestations.

```bash
gh attestation verify dist/vpsinspect_* -R vpsinspect/vpsinspect
sha256sum -c SHA256SUMS.txt
```
