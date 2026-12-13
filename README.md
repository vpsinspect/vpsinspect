# vpsinspect

Read-only Linux VPS security inspection and scoring (Go, `CGO_ENABLED=0` static binaries).

- **Module path:** `github.com/vpsinspect/vpsinspect`
- **License:** MIT
- **Status:** v0.1 started — `pkg/facts` reads `/etc/os-release`; full audit engine still to come per [master spec](https://github.com/vpsinspect/.github/blob/main/NAMESPACES.md).

## Build (local)

**End users:** install a [release binary](https://github.com/vpsinspect/vpsinspect/releases) — no Go required.

**From source:** `make` runs `scripts/ensure-go.sh` first. If Go **1.26+** is not on your `PATH`, it downloads **1.26.12** into `.tools/go` (repo-local, no `sudo`).

```bash
make vendor build
./vpsinspect --version
./vpsinspect              # e.g. Ubuntu 24.04.3 LTS
./vpsinspect --json       # OS facts as JSON
```

Needs `curl`, `tar`, and network on the **first** build only (to fetch the toolchain).

## Verify a release (after `v0.0.1+`)

```bash
gh attestation verify dist/vpsinspect_* -R vpsinspect/vpsinspect
sha256sum -c SHA256SUMS.txt
```