# mess.systems DevSecOps Reference Pipeline

Stage 1 reference security pipeline for `mess.systems` repositories: pinned open-source
scanners producing SARIF v2.1.0, merged and evaluated by a single dependency-free policy
gate in both GitHub Actions and Forgejo Actions.

Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

## Why Apache-2.0

Apache-2.0 is compatible with MIT-licensed components (`AikidoSec/opengrep-rules`,
`betterleaks`) and matches `Trivy` (Apache-2.0). It also adds an explicit patent grant
for organizations adopting this pipeline. `Opengrep` (LGPL-2.1) is never vendored or
linked here; `scripts/install-tools.sh` downloads the official release binary at runtime
and verifies its SHA-256 checksum.

## Stage 1 Components (Pinned)

All versions and SHA-256 checksums are recorded in [`tools.lock.yaml`](tools.lock.yaml)
and verified on download by [`scripts/install-tools.sh`](scripts/install-tools.sh).
Verified on 2026-12-27.

| Component | Version / Commit | License | Role | Upstream |
| --- | --- | --- | --- | --- |
| Opengrep | `v2.2.0` | LGPL-2.1 | Static analysis (SAST), SARIF output | [release](https://github.com/opengrep/opengrep/releases/tag/v2.2.0) |
| AikidoSec/opengrep-rules | `7ac79affecf709eb7263a243b518a417cd7e0ab2` (2026-06-04) | MIT | Distributable Opengrep ruleset | [commit](https://github.com/AikidoSec/opengrep-rules/commit/7ac79affecf709eb7263a243b518a417cd7e0ab2) |
| betterleaks | `v2.0.3` | MIT | Secret scanning (`git` history default in CI, `fs` default locally), JSON v1 → SARIF | [release](https://github.com/betterleaks/betterleaks/releases/tag/v2.0.3) |
| Trivy | `v0.77.0` | Apache-2.0 | `fs` scan: `vuln`, `misconfig`, `license` (`--license-full`), SARIF | [release](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) |

### Important upstream findings

- **`AikidoSec/opengrep-rules` coverage is minimal right now.** At commit
  `7ac79affecf709eb7263a243b518a417cd7e0ab2`, the repository ships only **2 rules**:
  `github_workflow_prompt_injection` and `npm_staged_publishing_missing` (both targeting
  YAML workflows). It does not currently cover Python, Go, Kotlin/Java, TypeScript,
  or shell code.
- **`betterleaks` v2 removed its built-in SARIF reporter** (see the
  [v2 migration guide](https://github.com/betterleaks/betterleaks/blob/main/docs/v2_migration.md)).
  This pipeline runs `betterleaks` with `--validate=false --analyze=false --redact`
  (never `-v`, which enables live provider validation in v2) and converts its JSON
  report (`schema_version: "1"`) to SARIF v2.1.0 with
  [`scripts/betterleaks_to_sarif.py`](scripts/betterleaks_to_sarif.py). The converter
  also scrubs any unredacted value before writing SARIF.
- **Trivy SARIF severity filtering.** By default, Trivy omits `LOW` license findings
  from SARIF output. This pipeline passes `--severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL`
  and `--license-full` so the policy gate — not scanner defaults — decides what warns
  or blocks.

### Excluded due to licensing

The following are deliberately not used or redistributed here:
- `semgrep/semgrep-rules` (Semgrep Rules License v1.0: no distribution)
- `opengrep/opengrep-rules` (LGPL-2.1 + Commons Clause)
- CodeQL CLI (GitHub CodeQL Terms: not open source)
- SonarQube Community Build built-in analyzers (Sonar Source-Available License v1)
- Bearer (Elastic License 2.0)

Testing methodology inspiration is cited by link only:
[Jet Infosystems DevSecOps Laboratory](https://dso.jet.su/). No files or benchmark
archives from third parties are included in this repository.

## Policy Gate

[`scripts/sarif_gate.py`](scripts/sarif_gate.py) is a dependency-free Python 3 script
that merges tool SARIF v2.1.0 reports and evaluates them against a per-project policy
file (`.devsecops/policy.yaml`, or [`policy/default-policy.yaml`](policy/default-policy.yaml)
when absent).

Normalized severity order: `unknown < low < medium < high < critical`.

Default thresholds in `policy/default-policy.yaml`:

| Tool | Enabled | Warn at | Block at |
| --- | --- | --- | --- |
| `opengrep` | `true` | `low` | `high` |
| `betterleaks` | `true` | `low` | `medium` |
| `trivy` | `true` | `low` | `high` |

For `trivy`, `default-policy.yaml` sets `ignore_repo_license_files: true`. This
ignores Trivy license notices only for the repository's own top-level `LICENSE`,
`COPYING`, and `NOTICE` files (including `.md` and `.txt` variants). Subdirectory
files (such as `vendor/LICENSE` or `third_party/COPYING`), dependency licenses, and
non-license findings are still evaluated normally. Suppressed root license notices are
counted in the gate report (`suppressed_repo_licenses`) for transparency.

### Exceptions

Every exception entry in `exceptions:` must declare:
- `id`: unique identifier
- `tool`: `opengrep`, `betterleaks`, or `trivy`
- `rule_id`: exact SARIF `ruleId`
- `reason`: non-empty justification
- `expires`: ISO date `YYYY-MM-DD`

Optional fields: `path` (glob matched against finding URI; Trivy loose license files
resolve to the actual path from `message.text`) and `owner`.

**Expired exceptions always fail the gate** (exit code `1`), even if they do not match
any finding in the current scan. Missing reports for enabled tools fail with exit code `2`.

### Exit codes

- `0` — PASS (no blocking findings, no expired exceptions)
- `1` — FAIL (blocking finding(s) and/or expired exception(s))
- `2` — ERROR (invalid policy, malformed SARIF, or missing tool report)

## Adopting in a Project

1. Add `.devsecops/policy.yaml` (copy from `policy/default-policy.yaml` and adjust).
2. Add a caller workflow in `.github/workflows/devsecops.yml`:

```yaml
name: devsecops

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  stage1:
    uses: mess-systems/devsecops-pipeline/.github/workflows/devsecops-stage1.yml@main
    with:
      policy_path: .devsecops/policy.yaml
      betterleaks_mode: git # default in CI (checks out fetch-depth: 0)
```

Pin `@<commit-sha>` instead of `@main` once a release tag is published.

### Forgejo Actions

An equivalent reusable workflow lives at
[`.forgejo/workflows/devsecops-stage1.yml`](.forgejo/workflows/devsecops-stage1.yml).
Based on the [Forgejo Actions v17.0 docs](https://forgejo.org/docs/latest/user/actions/github-actions/):
- `permissions` is ignored by Forgejo Actions and omitted.
- Artifact upload uses the patched `https://code.forgejo.org/forgejo/upload-artifact@v5`
  because upstream `actions/upload-artifact@v4+` fails the GHES check on Forgejo.
- Minimal Debian bookworm runner images may need `curl`, `tar`, `sha256sum`, `bash`,
  and `python3`; the workflow checks for them explicitly.
- Shell fallback defaults guard against empty `workflow_call` input defaults on Forgejo Runner.
- **Not yet tested on a live Forgejo instance.**

## Local Usage

```sh
make test                              # Unit tests (no network required)
make lint                              # Shell and Python syntax checks
make install                           # Download pinned scanners + rules to .devsecops-tools/
make scan TARGET=/path/to/repo         # Run Opengrep, betterleaks, Trivy, and SARIF gate
```

Or invoke [`scripts/run-local.sh`](scripts/run-local.sh) directly:

```sh
./scripts/run-local.sh --target /path/to/repo --policy /path/to/repo/.devsecops/policy.yaml --out-dir .devsecops-out
```

Pass `--betterleaks-mode git` to scan full git history locally (matching the CI default),
and `--offline-trivy` after the first DB download to skip Trivy update checks.

## Stage 2 (TS/Bun, Containers, Shell, GitHub Actions, Lockfile SCA)

Added on branch `feat/stage2-ts-iac` after piloting Stage 1 on `linked-workspace`
(a TypeScript/Bun monorepo with Dockerfile, shell scripts, and GitHub Actions workflows —
zero Kotlin/Java/Python/Go files).

All Stage 2 binaries are pinned in [`tools.lock.yaml`](tools.lock.yaml) and downloaded
at runtime by [`scripts/install-stage2-tools.sh`](scripts/install-stage2-tools.sh).
GPL-3.0 binaries (`hadolint`, `shellcheck`) are never vendored or linked in this
Apache-2.0 repository.

| Component | Version | License | Format | Checksum source | Upstream |
| --- | --- | --- | --- | --- | --- |
| hadolint | `v2.17.0` | GPL-3.0 | Native SARIF | Upstream `checksums.sha256` | [release](https://github.com/hadolint/hadolint/releases/tag/v2.17.0) |
| shellcheck | `v0.12.0` | GPL-3.0 | JSON1 → SARIF ([`scripts/shellcheck_to_sarif.py`](scripts/shellcheck_to_sarif.py)) | Computed from official release archive | [release](https://github.com/koalaman/shellcheck/releases/tag/v0.12.0) |
| zizmor | `v1.33.1` | MIT | Native SARIF (`--offline`) | Computed from official release archive | [release](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1) |
| osv-scanner | `v2.8.1` | Apache-2.0 | Native SARIF (`bun.lock` & others) | Upstream `osv-scanner_SHA256SUMS` | [release](https://github.com/google/osv-scanner/releases/tag/v2.8.1) |

Default Stage 2 policy: [`policy/stage2-ts-iac-policy.yaml`](policy/stage2-ts-iac-policy.yaml).
Stage 2 runner also enables Trivy `--include-dev-deps` so dev-dependency CVEs in
lockfiles are visible to the policy gate.

```sh
make install-stage2
make scan-stage2 TARGET=/path/to/repo
```

## Requirements

Requirements derived (in our own words, citing [dso.jet.su](https://dso.jet.su/) by link only)
from the Jet Infosystems SAST testing methodology, including coverage status against Stage 1/2
and the KotlinMeter quality-evaluation plan (SASTmeter runs stay private):

- English: [`docs/requirements.en.md`](docs/requirements.en.md)
- Russian: [`docs/requirements.md`](docs/requirements.md)

## Roadmap (Not Yet Implemented)

- Language-specific SAST for JVM/Kotlin (SpotBugs + Find Security Bugs), Go (`gosec`),
  and Python (`Bandit`) — deferred until piloted on repositories that contain those languages.
- Own MIT-licensed Opengrep ruleset (to close the `AikidoSec/opengrep-rules` coverage gap).
- SBOM (`Syft`), `Dependency-Track`, finding aggregation/triage (`DefectDojo`),
  release/rule signing (`minisign`, `cosign`).
- Stage 3: LLM-assisted SARIF triage through a local model gateway with human sign-off.
