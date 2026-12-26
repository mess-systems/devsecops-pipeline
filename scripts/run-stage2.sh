#!/usr/bin/env bash
set -euo pipefail

# Runs Stage 1 + Stage 2 (TS/IaC/CI/SCA) scanners and evaluates all SARIF reports
# through the single policy gate.
# Scanners: opengrep, betterleaks, trivy (--include-dev-deps), hadolint,
#           shellcheck, zizmor, osv-scanner.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIPELINE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TARGET="."
POLICY=""
OUT_DIR=".devsecops-out"
TOOLS_DIR=".devsecops-tools"
TRIVY_CACHE_DIR=""
TODAY=""
OFFLINE_TRIVY="false"
BETTERLEAKS_MODE="git"
OSV_OFFLINE="false"

usage() {
  cat <<'EOF'
Usage: run-stage2.sh [options]

Options:
  --target PATH           Directory/repository to scan (default: .)
  --policy PATH           Policy YAML/JSON file (default: <target>/.devsecops/policy.yaml,
                          falling back to <pipeline>/policy/stage2-ts-iac-policy.yaml)
  --out-dir PATH          Output directory for SARIF and summary reports (default: .devsecops-out)
  --tools-dir PATH        Directory containing bin/ and rules/ (default: .devsecops-tools)
  --trivy-cache-dir PATH  Trivy cache directory (default: <tools-dir>/trivy-cache)
  --betterleaks-mode MODE fs or git (default: git)
  --offline-trivy         Pass --skip-db-update --skip-java-db-update --skip-check-update to Trivy
  --osv-offline           Skip osv-scanner (emit empty valid SARIF) when running fully offline
  --today YYYY-MM-DD      Override UTC evaluation date for policy expiry checks
  -h, --help              Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    --policy) POLICY="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --tools-dir) TOOLS_DIR="$2"; shift 2 ;;
    --trivy-cache-dir) TRIVY_CACHE_DIR="$2"; shift 2 ;;
    --betterleaks-mode) BETTERLEAKS_MODE="$2"; shift 2 ;;
    --offline-trivy) OFFLINE_TRIVY="true"; shift 1 ;;
    --osv-offline) OSV_OFFLINE="true"; shift 1 ;;
    --today) TODAY="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ ! -d "$TARGET" ]; then
  echo "Target directory not found: $TARGET" >&2
  exit 2
fi
TARGET_ABS="$(cd "$TARGET" && pwd)"

if [ -z "$POLICY" ]; then
  if [ -f "$TARGET_ABS/.devsecops/policy.yaml" ]; then
    POLICY="$TARGET_ABS/.devsecops/policy.yaml"
  else
    POLICY="$PIPELINE_ROOT/policy/stage2-ts-iac-policy.yaml"
  fi
fi

mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd)"

if [ ! -x "$TOOLS_DIR/bin/opengrep" ] || [ ! -x "$TOOLS_DIR/bin/betterleaks" ] || [ ! -x "$TOOLS_DIR/bin/trivy" ]; then
  "$SCRIPT_DIR/install-tools.sh" "$TOOLS_DIR"
fi
if [ ! -x "$TOOLS_DIR/bin/hadolint" ] || [ ! -x "$TOOLS_DIR/bin/shellcheck" ] || [ ! -x "$TOOLS_DIR/bin/zizmor" ] || [ ! -x "$TOOLS_DIR/bin/osv-scanner" ]; then
  "$SCRIPT_DIR/install-stage2-tools.sh" "$TOOLS_DIR"
fi
TOOLS_ABS="$(cd "$TOOLS_DIR" && pwd)"

if [ -z "$TRIVY_CACHE_DIR" ]; then
  TRIVY_CACHE_DIR="$TOOLS_ABS/trivy-cache"
fi
mkdir -p "$TRIVY_CACHE_DIR"

empty_sarif() {
  local out_file="$1"
  local tool_name="$2"
  local tool_ver="$3"
  python3 - "$out_file" "$tool_name" "$tool_ver" <<'PY'
import json, sys
from pathlib import Path
out, name, ver = sys.argv[1:4]
doc = {
    "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": name, "version": ver, "rules": []}}, "results": []}],
}
Path(out).write_text(json.dumps(doc, indent=2) + "
", encoding="utf-8")
PY
}

echo "==> [1/8] Opengrep v2.2.0 (AikidoSec/opengrep-rules, MIT)"
(
  cd "$TOOLS_ABS/rules"
  "$TOOLS_ABS/bin/opengrep" scan     --config aikido-rules     --sarif     --sarif-output "$OUT_ABS/opengrep.sarif"     --no-error     --quiet     "$TARGET_ABS" >/dev/null
)

echo "==> [2/8] betterleaks v2.0.3 (${BETTERLEAKS_MODE}, validation/analysis disabled, redacted)"
BL_ARGS=(
  "$BETTERLEAKS_MODE" "$TARGET_ABS"
  --validate=false
  --analyze=false
  --redact
  --no-banner
  --no-color
  --silent
  --exit-code=0
  -o "$OUT_ABS/betterleaks.json"
)
if [ -f "$TARGET_ABS/.betterleaksignore" ]; then
  BL_ARGS+=(--ignore-file "$TARGET_ABS/.betterleaksignore")
fi
"$TOOLS_ABS/bin/betterleaks" "${BL_ARGS[@]}"

python3 "$SCRIPT_DIR/betterleaks_to_sarif.py"   --input "$OUT_ABS/betterleaks.json"   --output "$OUT_ABS/betterleaks.sarif"   --base-dir "$TARGET_ABS"

echo "==> [3/8] Trivy v0.77.0 (fs: vuln, misconfig, license, --include-dev-deps)"
TRIVY_ARGS=(
  fs
  --cache-dir "$TRIVY_CACHE_DIR"
  --scanners vuln,misconfig,license
  --license-full
  --include-dev-deps
  --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL
  --format sarif
  --output "$OUT_ABS/trivy.sarif"
  --exit-code 0
  --skip-dirs .git
)
if [ "$OFFLINE_TRIVY" = "true" ]; then
  TRIVY_ARGS+=(--skip-db-update --skip-java-db-update --skip-check-update)
fi
"$TOOLS_ABS/bin/trivy" "${TRIVY_ARGS[@]}" "$TARGET_ABS"

echo "==> [4/8] hadolint v2.17.0 (Dockerfiles)"
mapfile -t DOCKERFILES < <(find "$TARGET_ABS" -not -path '*/.git/*' -not -path '*/node_modules/*' -type f \( -name 'Dockerfile' -o -name 'Dockerfile.*' \) | sort)
if [ "${#DOCKERFILES[@]}" -gt 0 ]; then
  "$TOOLS_ABS/bin/hadolint" --format sarif "${DOCKERFILES[@]}" > "$OUT_ABS/hadolint.sarif" || true
else
  empty_sarif "$OUT_ABS/hadolint.sarif" "hadolint" "2.17.0"
fi

echo "==> [5/8] shellcheck v0.12.0 (shell scripts)"
mapfile -t SH_FILES < <(find "$TARGET_ABS" -not -path '*/.git/*' -not -path '*/node_modules/*' -type f -name '*.sh' | sort)
if [ "${#SH_FILES[@]}" -gt 0 ]; then
  "$TOOLS_ABS/bin/shellcheck" --format=json1 "${SH_FILES[@]}" > "$OUT_ABS/shellcheck.json" || true
  python3 "$SCRIPT_DIR/shellcheck_to_sarif.py"     --input "$OUT_ABS/shellcheck.json"     --output "$OUT_ABS/shellcheck.sarif"     --base-dir "$TARGET_ABS"     --version "0.12.0"
else
  empty_sarif "$OUT_ABS/shellcheck.sarif" "shellcheck" "0.12.0"
fi

echo "==> [6/8] zizmor v1.33.1 (GitHub Actions workflows, offline)"
if [ -d "$TARGET_ABS/.github/workflows" ]; then
  "$TOOLS_ABS/bin/zizmor" --offline --format=sarif "$TARGET_ABS/.github/workflows" > "$OUT_ABS/zizmor.sarif" || true
else
  empty_sarif "$OUT_ABS/zizmor.sarif" "zizmor" "1.33.1"
fi

echo "==> [7/8] osv-scanner v2.8.1 (lockfile SCA)"
if [ "$OSV_OFFLINE" = "true" ]; then
  empty_sarif "$OUT_ABS/osv-scanner.sarif" "osv-scanner" "2.8.1"
else
  mapfile -t LOCKFILES < <(find "$TARGET_ABS" -not -path '*/.git/*' -not -path '*/node_modules/*' -type f \( -name 'bun.lock' -o -name 'package-lock.json' -o -name 'yarn.lock' -o -name 'pnpm-lock.yaml' -o -name 'go.sum' -o -name 'poetry.lock' -o -name 'uv.lock' -o -name 'Cargo.lock' -o -name 'gradle.lockfile' \) | sort)
  if [ "${#LOCKFILES[@]}" -gt 0 ]; then
    OSV_ARGS=(scan source --format sarif --output-file "$OUT_ABS/osv-scanner.sarif")
    for lf in "${LOCKFILES[@]}"; do
      OSV_ARGS+=(--lockfile "$lf")
    done
    "$TOOLS_ABS/bin/osv-scanner" "${OSV_ARGS[@]}" || true
  else
    empty_sarif "$OUT_ABS/osv-scanner.sarif" "osv-scanner" "2.8.1"
  fi
fi

echo "==> [8/8] SARIF gate"
GATE_ARGS=(
  --policy "$POLICY"
  --base-dir "$TARGET_ABS"
  --sarif "opengrep=$OUT_ABS/opengrep.sarif"
  --sarif "betterleaks=$OUT_ABS/betterleaks.sarif"
  --sarif "trivy=$OUT_ABS/trivy.sarif"
  --sarif "hadolint=$OUT_ABS/hadolint.sarif"
  --sarif "shellcheck=$OUT_ABS/shellcheck.sarif"
  --sarif "zizmor=$OUT_ABS/zizmor.sarif"
  --sarif "osv-scanner=$OUT_ABS/osv-scanner.sarif"
  --merged-out "$OUT_ABS/merged.sarif"
  --json-out "$OUT_ABS/gate-report.json"
  --summary-out "$OUT_ABS/summary.md"
)
if [ -n "$TODAY" ]; then
  GATE_ARGS+=(--today "$TODAY")
fi
python3 "$SCRIPT_DIR/sarif_gate.py" "${GATE_ARGS[@]}"
