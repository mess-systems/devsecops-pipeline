#!/usr/bin/env bash
set -euo pipefail

# Downloads pinned Stage 1 scanners and AikidoSec/opengrep-rules (MIT)
# from official releases and verifies SHA-256 checksums.
# No third-party binaries or rules are committed to this repository.

TOOLS_DIR="${1:-.devsecops-tools}"
mkdir -p "$TOOLS_DIR/bin" "$TOOLS_DIR/rules" "$TOOLS_DIR/tmp"
trap 'rm -rf "$TOOLS_DIR/tmp"' EXIT

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)
    OPENGREP_URL="https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86"
    OPENGREP_SHA256="c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"
    BETTERLEAKS_URL="https://github.com/betterleaks/betterleaks/releases/download/v2.0.3/betterleaks_2.0.3_linux_x64.tar.gz"
    BETTERLEAKS_SHA256="08300905d9c526a19712779ba05084a734ed9fdcc633da72a8ec4a708a6ba2ac"
    TRIVY_URL="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz"
    TRIVY_SHA256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
    ;;
  aarch64|arm64)
    OPENGREP_URL="https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_aarch64"
    OPENGREP_SHA256="135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca"
    BETTERLEAKS_URL="https://github.com/betterleaks/betterleaks/releases/download/v2.0.3/betterleaks_2.0.3_linux_arm64.tar.gz"
    BETTERLEAKS_SHA256="8790663ed57553f56aa8b750773c745fc900a5bf88055a224317fea37f096927"
    TRIVY_URL="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-ARM64.tar.gz"
    TRIVY_SHA256="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595"
    ;;
  *)
    echo "Unsupported architecture: $ARCH (supported: x86_64/amd64, aarch64/arm64)" >&2
    exit 2
    ;;
esac

RULES_COMMIT="7ac79affecf709eb7263a243b518a417cd7e0ab2"
RULES_URL="https://github.com/AikidoSec/opengrep-rules/archive/${RULES_COMMIT}.tar.gz"
RULES_SHA256="8b683f8e5907b368763c8e05bdbf298607da22ad4e34625166ce950bfe8d1e51"
RULES_DIR="$TOOLS_DIR/rules/aikido-rules"

verify_sha256() {
  local file="$1"
  local expected="$2"
  echo "${expected}  ${file}" | sha256sum -c -
}

# 1. Opengrep v2.2.0
if [ ! -x "$TOOLS_DIR/bin/opengrep" ] || [ "$("$TOOLS_DIR/bin/opengrep" --version 2>/dev/null || true)" != "2.2.0" ]; then
  echo "Installing Opengrep v2.2.0..."
  curl -fsSL -o "$TOOLS_DIR/tmp/opengrep" "$OPENGREP_URL"
  verify_sha256 "$TOOLS_DIR/tmp/opengrep" "$OPENGREP_SHA256"
  install -m 0755 "$TOOLS_DIR/tmp/opengrep" "$TOOLS_DIR/bin/opengrep"
fi

# 2. AikidoSec/opengrep-rules (MIT, pinned commit)
if [ ! -f "$RULES_DIR/.commit" ] || [ "$(cat "$RULES_DIR/.commit")" != "$RULES_COMMIT" ]; then
  echo "Installing AikidoSec/opengrep-rules@${RULES_COMMIT}..."
  curl -fsSL -o "$TOOLS_DIR/tmp/aikido-rules.tar.gz" "$RULES_URL"
  verify_sha256 "$TOOLS_DIR/tmp/aikido-rules.tar.gz" "$RULES_SHA256"
  rm -rf "$RULES_DIR"
  mkdir -p "$RULES_DIR"
  tar -xzf "$TOOLS_DIR/tmp/aikido-rules.tar.gz" -C "$TOOLS_DIR/tmp"
  cp -R "$TOOLS_DIR/tmp/opengrep-rules-${RULES_COMMIT}/rules/." "$RULES_DIR/"
  cp "$TOOLS_DIR/tmp/opengrep-rules-${RULES_COMMIT}/LICENSE" "$RULES_DIR/LICENSE"
  echo "$RULES_COMMIT" > "$RULES_DIR/.commit"
fi

# 3. betterleaks v2.0.3
if [ ! -x "$TOOLS_DIR/bin/betterleaks" ] || [ "$("$TOOLS_DIR/bin/betterleaks" --version 2>/dev/null || true)" != "2.0.3" ]; then
  echo "Installing betterleaks v2.0.3..."
  curl -fsSL -o "$TOOLS_DIR/tmp/betterleaks.tar.gz" "$BETTERLEAKS_URL"
  verify_sha256 "$TOOLS_DIR/tmp/betterleaks.tar.gz" "$BETTERLEAKS_SHA256"
  tar -xzf "$TOOLS_DIR/tmp/betterleaks.tar.gz" -C "$TOOLS_DIR/tmp" betterleaks
  install -m 0755 "$TOOLS_DIR/tmp/betterleaks" "$TOOLS_DIR/bin/betterleaks"
fi

# 4. Trivy v0.77.0
if [ ! -x "$TOOLS_DIR/bin/trivy" ] || ! "$TOOLS_DIR/bin/trivy" --version 2>/dev/null | grep -q "Version: 0.77.0"; then
  echo "Installing Trivy v0.77.0..."
  curl -fsSL -o "$TOOLS_DIR/tmp/trivy.tar.gz" "$TRIVY_URL"
  verify_sha256 "$TOOLS_DIR/tmp/trivy.tar.gz" "$TRIVY_SHA256"
  tar -xzf "$TOOLS_DIR/tmp/trivy.tar.gz" -C "$TOOLS_DIR/tmp" trivy
  install -m 0755 "$TOOLS_DIR/tmp/trivy" "$TOOLS_DIR/bin/trivy"
fi

echo "Installed Stage 1 tools in $TOOLS_DIR:"
echo "  opengrep:    $("$TOOLS_DIR/bin/opengrep" --version)"
echo "  betterleaks: $("$TOOLS_DIR/bin/betterleaks" --version)"
echo "  trivy:       $("$TOOLS_DIR/bin/trivy" --version | head -n 1)"
echo "  aikido-rules commit: $(cat "$RULES_DIR/.commit")"
