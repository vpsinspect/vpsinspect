#!/usr/bin/env bash
# Print a Go toolchain path for this repo (stdout). Installs a pinned release under
# .tools/go when none is on PATH or the version is too old.
set -euo pipefail

readonly WANT_GO_VERSION="${WANT_GO_VERSION:-1.26.12}"
readonly MIN_GO_VERSION="${MIN_GO_VERSION:-1.26}"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
toolchain="${root}/.tools/go"
toolchain_bin="${toolchain}/bin/go"

log() {
  printf 'ensure-go: %s\n' "$*" >&2
}

go_version_ok() {
  local gobin="$1"
  local ver
  ver="$("$gobin" version 2>/dev/null | awk '{print $3}' | sed 's/^go//')"
  [[ -n "$ver" ]] || return 1
  printf '%s\n%s\n' "$MIN_GO_VERSION" "$ver" | sort -V -C
}

pick_system_go() {
  if command -v go >/dev/null 2>&1; then
    local sys
    sys="$(command -v go)"
    if go_version_ok "$sys"; then
      printf '%s\n' "$sys"
      return 0
    fi
    log "found $(go version) but need Go ${MIN_GO_VERSION}+; installing ${WANT_GO_VERSION} under .tools/go"
  fi
  return 1
}

detect_platform() {
  local os arch goos goarch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux) goos=linux ;;
    Darwin) goos=darwin ;;
    *)
      log "unsupported OS: $os — install Go ${WANT_GO_VERSION}+ yourself: https://go.dev/dl/"
      exit 1
      ;;
  esac
  case "$arch" in
    x86_64|amd64) goarch=amd64 ;;
    aarch64|arm64) goarch=arm64 ;;
    *)
      log "unsupported CPU: $arch — install Go ${WANT_GO_VERSION}+ yourself: https://go.dev/dl/"
      exit 1
      ;;
  esac
  printf '%s %s\n' "$goos" "$goarch"
}

install_local_go() {
  if [[ -x "$toolchain_bin" ]] && go_version_ok "$toolchain_bin"; then
    printf '%s\n' "$toolchain_bin"
    return 0
  fi

  read -r goos goarch < <(detect_platform)
  local archive="go${WANT_GO_VERSION}.${goos}-${goarch}.tar.gz"
  local url="https://go.dev/dl/${archive}"
  local tmp
  tmp="$(mktemp -d)"

  log "downloading Go ${WANT_GO_VERSION} for ${goos}/${goarch} (first build only)…"
  curl -fsSL -o "${tmp}/${archive}" "$url"
  rm -rf "$toolchain"
  mkdir -p "${root}/.tools"
  tar -C "${root}/.tools" -xzf "${tmp}/${archive}"
  rm -rf "$tmp"

  if [[ ! -x "$toolchain_bin" ]]; then
    log "install failed: ${toolchain_bin} missing"
    exit 1
  fi
  log "installed $( "$toolchain_bin" version ) at .tools/go"
  printf '%s\n' "$toolchain_bin"
}

main() {
  if pick_system_go; then
    exit 0
  fi
  install_local_go
}

main "$@"