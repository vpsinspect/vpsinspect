#!/usr/bin/env bash
# One-command read-only VPS security audit.
# Published as a versioned GitHub Release asset by .github/workflows/release.yml.
set -euo pipefail

REPO="vpsinspect/vpsinspect"
TAG="@VERSION@"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

tmp=""

cleanup() {
  if [[ -n "${tmp}" && -d "${tmp}" ]]; then
    rm -rf "${tmp}"
  fi
}

fail() {
  printf 'vpsinspect audit: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

fetch() {
  local url="$1"
  local dest="$2"
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --retry 3 --retry-delay 2 --connect-timeout 15 -o "${dest}" "${url}"
}

main() {
  if [[ ! "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
    fail "this template is not a published release asset (use audit.sh from a GitHub Release)"
  fi

  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    fail "root is required for a complete audit (sshd -T, firewall, Docker, authorized_keys). Re-run the command with 'sudo bash'."
  fi

  require_cmd curl
  require_cmd sha256sum
  require_cmd awk
  require_cmd uname
  require_cmd mktemp

  [[ "$(uname -s)" == "Linux" ]] || fail "unsupported operating system: $(uname -s) (Linux required)"

  local arch
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) fail "unsupported architecture: $(uname -m) (linux amd64 and arm64 are published)" ;;
  esac

  local asset="vpsinspect_${TAG}_linux_${arch}"
  local expected_version="${TAG#v}"
  local binary sums

  tmp="$(mktemp -d "${TMPDIR:-/tmp}/vpsinspect-audit.XXXXXX")"
  trap cleanup EXIT
  binary="${tmp}/${asset}"
  sums="${tmp}/SHA256SUMS.txt"

  printf 'vpsinspect %s (%s): downloading and verifying...\n' "${TAG}" "${arch}" >&2
  fetch "${BASE_URL}/SHA256SUMS.txt" "${sums}"
  fetch "${BASE_URL}/${asset}" "${binary}"

  local expected
  expected="$(awk -v name="${asset}" '$2 == name { print $1; found = 1 } END { if (!found) exit 1 }' "${sums}")" \
    || fail "no SHA-256 entry for ${asset} in SHA256SUMS.txt"
  if [[ ! "${expected}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    fail "invalid SHA-256 entry for ${asset} in SHA256SUMS.txt"
  fi

  local actual
  actual="$(sha256sum "${binary}" | awk '{print $1}')"
  if [[ "${actual,,}" != "${expected,,}" ]]; then
    fail "SHA-256 mismatch for ${asset}; refusing to run the downloaded binary"
  fi

  chmod 0755 "${binary}"

  local got_version
  got_version="$("${binary}" --version)"
  if [[ "${got_version}" != "${expected_version}" ]]; then
    fail "version mismatch: expected ${expected_version}, downloaded binary reports ${got_version}"
  fi

  if command -v cosign >/dev/null 2>&1; then
    local bundle
    bundle="${binary}.cosign.bundle"
    fetch "${BASE_URL}/${asset}.cosign.bundle" "${bundle}" \
      || fail "failed to download Cosign bundle for ${asset}; refusing to run the downloaded binary"
    if cosign verify-blob \
      --bundle "${bundle}" \
      --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${TAG}" \
      --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
      "${binary}" >/dev/null; then
      printf 'Cosign signature verified.\n' >&2
    else
      fail "Cosign signature verification failed for ${asset}; refusing to run the downloaded binary"
    fi
  fi

  "${binary}" "$@"
}

main "$@"
