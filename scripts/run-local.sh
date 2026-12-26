#!/usr/bin/env bash
set -euo pipefail

# Runs Stage 1 scanners (Opengrep, betterleaks, Trivy) and the SARIF gate locally.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIPELINE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TARGET="."
POLICY=""
OUT_DIR=".devsecops-out"
TOOLS_DIR=".devsecops-tools"
TRIVY_CACHE_DIR=""
TODAY=""
OFFLINE_TRIVY="false"
INCLUDE_DEV_DEPS="false"
BETTERLEAKS_MODE="fs"

usage() {
  cat <<'EOF'
Usage: run-local.sh [options]

Options:
  --target PATH           Directory/repository to scan (default: .)
  --policy PATH           Policy YAML/JSON file (default: <target>/.devsecops/policy.yaml,
                          falling back to <pipeline>/policy/default-policy.yaml)
  --out-dir PATH          Output directory for SARIF and summary reports (default: .devsecops-out)
  --tools-dir PATH        Directory containing bin/ and rules/ (default: .devsecops-tools)
  --trivy-cache-dir PATH  Trivy cache directory (default: <tools-dir>/trivy-cache)
  --betterleaks-mode MODE fs or git (default: fs)
  --include-dev-deps      Pass --include-dev-deps to Trivy
  --offline-trivy         Pass --skip-db-update --skip-java-db-update --skip-check-update to Trivy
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
    --include-dev-deps) INCLUDE_DEV_DEPS="true"; shift 1 ;;
    --offline-trivy) OFFLINE_TRIVY="true"; shift 1 ;;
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
    POLICY="$PIPELINE_ROOT/policy/default-policy.yaml"
  fi
fi

mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd)"

if [ ! -x "$TOOLS_DIR/bin/opengrep" ] || [ ! -x "$TOOLS_DIR/bin/betterleaks" ] || [ ! -x "$TOOLS_DIR/bin/trivy" ]; then
  "$SCRIPT_DIR/install-tools.sh" "$TOOLS_DIR"
fi
TOOLS_ABS="$(cd "$TOOLS_DIR" && pwd)"

if [ -z "$TRIVY_CACHE_DIR" ]; then
  TRIVY_CACHE_DIR="$TOOLS_ABS/trivy-cache"
fi
mkdir -p "$TRIVY_CACHE_DIR"

echo "==> [1/4] Opengrep v2.2.0 (AikidoSec/opengrep-rules, MIT)"
# Run from rules parent directory with relative config name so SARIF rule IDs
# remain short and portable across machines/runners.
(
  cd "$TOOLS_ABS/rules"
  "$TOOLS_ABS/bin/opengrep" scan \
    --config aikido-rules \
    --sarif \
    --sarif-output "$OUT_ABS/opengrep.sarif" \
    --no-error \
    --quiet \
    "$TARGET_ABS" >/dev/null
)

echo "==> [2/4] betterleaks v2.0.3 (${BETTERLEAKS_MODE}, validation/analysis disabled, redacted)"
# Never pass -v: in betterleaks v2, -v enables live credential validation.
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

python3 "$SCRIPT_DIR/betterleaks_to_sarif.py" \
  --input "$OUT_ABS/betterleaks.json" \
  --output "$OUT_ABS/betterleaks.sarif" \
  --base-dir "$TARGET_ABS"

echo "==> [3/4] Trivy v0.77.0 (fs: vuln, misconfig, license)"
TRIVY_ARGS=(
  fs
  --cache-dir "$TRIVY_CACHE_DIR"
  --scanners vuln,misconfig,license
  --license-full
  --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL
  --format sarif
  --output "$OUT_ABS/trivy.sarif"
  --exit-code 0
  --skip-dirs .git
)
if [ "$INCLUDE_DEV_DEPS" = "true" ]; then
  TRIVY_ARGS+=(--include-dev-deps)
fi
if [ "$OFFLINE_TRIVY" = "true" ]; then
  TRIVY_ARGS+=(--skip-db-update --skip-java-db-update --skip-check-update)
fi
"$TOOLS_ABS/bin/trivy" "${TRIVY_ARGS[@]}" "$TARGET_ABS"

echo "==> [4/4] SARIF gate"
GATE_ARGS=(
  --policy "$POLICY"
  --base-dir "$TARGET_ABS"
  --sarif "opengrep=$OUT_ABS/opengrep.sarif"
  --sarif "betterleaks=$OUT_ABS/betterleaks.sarif"
  --sarif "trivy=$OUT_ABS/trivy.sarif"
  --merged-out "$OUT_ABS/merged.sarif"
  --json-out "$OUT_ABS/gate-report.json"
  --summary-out "$OUT_ABS/summary.md"
)
if [ -n "$TODAY" ]; then
  GATE_ARGS+=(--today "$TODAY")
fi
python3 "$SCRIPT_DIR/sarif_gate.py" "${GATE_ARGS[@]}"
