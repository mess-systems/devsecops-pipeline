#!/usr/bin/env bash
set -euo pipefail

# Downloads pinned Stage 2 (TS/IaC/CI/SCA) scanners from official GitHub releases
# and verifies SHA-256 checksums recorded in tools.lock.yaml.
# Note: GPL-3.0 binaries (hadolint, shellcheck) are NEVER vendored or linked in
# this Apache-2.0 repository; they are fetched at runtime as standalone executables.

TOOLS_DIR="${1:-.devsecops-tools}"
mkdir -p "$TOOLS_DIR/bin" "$TOOLS_DIR/tmp"
trap 'rm -rf "$TOOLS_DIR/tmp"' EXIT

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)
    HADOLINT_URL="https://github.com/hadolint/hadolint/releases/download/v2.17.0/hadolint-linux-x86_64"
    HADOLINT_SHA256="f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3"
    SHELLCHECK_URL="https://github.com/koalaman/shellcheck/releases/download/v0.12.0/shellcheck-v0.12.0.linux.x86_64.tar.gz"
    SHELLCHECK_SHA256="11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e"
    ZIZMOR_URL="https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz"
    ZIZMOR_SHA256="3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43"
    OSV_URL="https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64"
    OSV_SHA256="57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f"
    ;;
  aarch64|arm64)
    HADOLINT_URL="https://github.com/hadolint/hadolint/releases/download/v2.17.0/hadolint-linux-arm64"
    HADOLINT_SHA256="10253e832d05a2a0abeae267260d2b046517b7e6249340f55672b6eb300f6ecf"
    SHELLCHECK_URL="https://github.com/koalaman/shellcheck/releases/download/v0.12.0/shellcheck-v0.12.0.linux.aarch64.tar.gz"
    SHELLCHECK_SHA256="67c620344c90f87fe229844d537bc45499c9e6bb93efeb136d0ccf05b6f51aed"
    ZIZMOR_URL="https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-aarch64-unknown-linux-gnu.tar.gz"
    ZIZMOR_SHA256="aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35"
    OSV_URL="https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_arm64"
    OSV_SHA256="883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc"
    ;;
  *)
    echo "Unsupported architecture: $ARCH (supported: x86_64/amd64, aarch64/arm64)" >&2
    exit 2
    ;;
esac

verify_sha256() {
  local file="$1"
  local expected="$2"
  echo "${expected}  ${file}" | sha256sum -c -
}

# 1. hadolint v2.17.0 (GPL-3.0, upstream checksums.sha256)
if [ ! -x "$TOOLS_DIR/bin/hadolint" ] || ! "$TOOLS_DIR/bin/hadolint" --version 2>/dev/null | grep -q "2.17.0"; then
  echo "Installing hadolint v2.17.0..."
  curl -fsSL -o "$TOOLS_DIR/tmp/hadolint" "$HADOLINT_URL"
  verify_sha256 "$TOOLS_DIR/tmp/hadolint" "$HADOLINT_SHA256"
  install -m 0755 "$TOOLS_DIR/tmp/hadolint" "$TOOLS_DIR/bin/hadolint"
fi

# 2. shellcheck v0.12.0 (GPL-3.0, pinned archive SHA-256)
if [ ! -x "$TOOLS_DIR/bin/shellcheck" ] || ! "$TOOLS_DIR/bin/shellcheck" --version 2>/dev/null | grep -q "version: 0.12.0"; then
  echo "Installing shellcheck v0.12.0..."
  curl -fsSL -o "$TOOLS_DIR/tmp/shellcheck.tar.gz" "$SHELLCHECK_URL"
  verify_sha256 "$TOOLS_DIR/tmp/shellcheck.tar.gz" "$SHELLCHECK_SHA256"
  tar -xzf "$TOOLS_DIR/tmp/shellcheck.tar.gz" -C "$TOOLS_DIR/tmp"
  install -m 0755 "$TOOLS_DIR/tmp/shellcheck-v0.12.0/shellcheck" "$TOOLS_DIR/bin/shellcheck"
fi

# 3. zizmor v1.33.1 (MIT, pinned archive SHA-256)
if [ ! -x "$TOOLS_DIR/bin/zizmor" ] || ! "$TOOLS_DIR/bin/zizmor" --version 2>/dev/null | grep -q "1.33.1"; then
  echo "Installing zizmor v1.33.1..."
  curl -fsSL -o "$TOOLS_DIR/tmp/zizmor.tar.gz" "$ZIZMOR_URL"
  verify_sha256 "$TOOLS_DIR/tmp/zizmor.tar.gz" "$ZIZMOR_SHA256"
  tar -xzf "$TOOLS_DIR/tmp/zizmor.tar.gz" -C "$TOOLS_DIR/tmp" zizmor
  install -m 0755 "$TOOLS_DIR/tmp/zizmor" "$TOOLS_DIR/bin/zizmor"
fi

# 4. osv-scanner v2.8.1 (Apache-2.0, upstream osv-scanner_SHA256SUMS)
if [ ! -x "$TOOLS_DIR/bin/osv-scanner" ] || ! "$TOOLS_DIR/bin/osv-scanner" --version 2>/dev/null | grep -q "2.8.1"; then
  echo "Installing osv-scanner v2.8.1..."
  curl -fsSL -o "$TOOLS_DIR/tmp/osv-scanner" "$OSV_URL"
  verify_sha256 "$TOOLS_DIR/tmp/osv-scanner" "$OSV_SHA256"
  install -m 0755 "$TOOLS_DIR/tmp/osv-scanner" "$TOOLS_DIR/bin/osv-scanner"
fi

echo "Installed Stage 2 tools in $TOOLS_DIR:"
echo "  hadolint:    $("$TOOLS_DIR/bin/hadolint" --version)"
echo "  shellcheck:  $("$TOOLS_DIR/bin/shellcheck" --version | awk '/^version:/{print $2}')"
echo "  zizmor:      $("$TOOLS_DIR/bin/zizmor" --version)"
echo "  osv-scanner: $("$TOOLS_DIR/bin/osv-scanner" --version | head -n 1)"
