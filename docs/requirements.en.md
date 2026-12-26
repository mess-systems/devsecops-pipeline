# Requirements for `mess-systems/devsecops-pipeline`

> **Languages:** English (this file) · [Русская версия](requirements.md)

- **Status:** active requirements baseline (stacked on PR #1 `feat/stage2-ts-iac`).
- **Methodology structure reference:** Jet Infosystems DevSecOps Laboratory open SAST testing methodology — [https://dso.jet.su/](https://dso.jet.su/) (materials retrieved 2026-12-27).
- **Actual source counts:** **148** functional requirements (sections General, SAST Functionality, IAM, and Other Functionality, including 41 languages and item #69 on SCA reachability) and **160** non-functional checks (8 projects × 20 checks: 128 positive expected detections and 32 negative control checks).
- **Licensing and clean-room note:** every requirement below is rewritten in our own words for an open-source reference pipeline (Apache-2.0). No files, source code, tables, or test cases from SASTmeter are included in this repository, and no links point to SASTmeter code or files. Each section cites [https://dso.jet.su/](https://dso.jet.su/) by link only.

---

## 1. Implementation Baseline Evaluated

Coverage is mapped against the repository contents as of 2026-12-27:

- **`stage1` (branch `main`, commit `f3876ac`):**
  - `Opengrep v2.2.0` (LGPL-2.1, external CLI) + `AikidoSec/opengrep-rules` (MIT, commit `7ac79affecf709eb7263a243b518a417cd7e0ab2`, currently shipping only **2 YAML workflow rules**).
  - `betterleaks v2.0.3` (MIT): `--validate=false --analyze=false --redact`, defaulting to `git` history in CI and `fs` locally, converted via `scripts/betterleaks_to_sarif.py`.
  - `Trivy v0.77.0` (Apache-2.0): `fs`, `--scanners vuln,misconfig,license --license-full --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --format sarif`.
  - `scripts/sarif_gate.py`: dependency-free Python 3 gate merging SARIF v2.1.0, normalizing severity, loading YAML/JSON policy, failing expired `expires` exceptions, filtering root-level `LICENSE`/`COPYING`/`NOTICE`, writing `merged.sarif`, `gate-report.json`, `summary.md`, exit codes `0` / `1` / `2`.
  - Reusable workflows: `.github/workflows/devsecops-stage1.yml` (verified on a live run) and `.forgejo/workflows/devsecops-stage1.yml` (not yet tested on a live Forgejo instance).
- **`stage2` (branch `feat/stage2-ts-iac`, commit `d4ea56c`, open as PR #1, not yet merged into `main`):**
  - `hadolint v2.17.0` (GPL-3.0, external CLI): Dockerfile → SARIF.
  - `shellcheck v0.12.0` (GPL-3.0, external CLI): `*.sh` → JSON1 → `scripts/shellcheck_to_sarif.py` → SARIF v2.1.0.
  - `zizmor v1.33.1` (MIT): `.github/workflows` (`--offline --format=sarif`).
  - `osv-scanner v2.8.1` (Apache-2.0): lockfile SCA (`bun.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `go.sum`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `gradle.lockfile`) → SARIF v2.1.0.
  - Scripts `scripts/run-stage2.sh`, `scripts/install-stage2-tools.sh`, policy `policy/stage2-ts-iac-policy.yaml`. Reusable CI workflows for Stage 2 do not exist yet.
- **`planned`:** not implemented yet.

---

## 2. Priority and Coverage Legend

**Priorities (adapted to an open-source reference CI pipeline):**
- `must` — required for the target `mess.systems` reference solution.
- `should` — desirable for enterprise-ready adoption after the base CI gate.
- `may` — optional, niche, or relevant only if a server-side registry is added.

**Coverage statuses:**
- `covered` — implemented at the stated stage and backed by code/tests.
- `partial` — partially implemented (e.g., engine present without rules, local script without reusable CI workflow, or declarative config without UI).
- `gap` — missing and requires implementation.
- `N/A-by-design` — intentionally excluded from a CI-only pipeline (e.g., commercial license timers or server-side user/RBAC management delegated to GitHub/Forgejo).

**ID format:** `DSP-<SECTION>-NNN`.

---

## 3. Summary Counts

| Section | Code | Title | Total | `covered` | `partial` | `gap` | `N/A-by-design` |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| 4.1 | `ARCH` | General Requirements and Architecture | 7 | 2 | 2 | 2 | 1 |
| 4.2 | `PROJ` | Project Management | 7 | 2 | 4 | 1 | 0 |
| 4.3 | `LANG` | Supported Languages (Kotlin Mandatory) | 41 | 0 | 0 | 28 | 13 |
| 4.4 | `SAST` | Static Analysis Capabilities | 19 | 1 | 9 | 8 | 1 |
| 4.5 | `SCA` | Scan Types: SCA Reachability | 1 | 0 | 0 | 1 | 0 |
| 4.6 | `SCAN` | Scan Execution Management | 5 | 0 | 2 | 1 | 2 |
| 4.7 | `RES` | Results and Triage Management | 4 | 0 | 3 | 1 | 0 |
| 4.8 | `IAM` | IAM Integration and Role Model | 17 | 2 | 1 | 0 | 14 |
| 4.9 | `REP` | Reporting, SARIF, and Dashboards | 21 | 3 | 2 | 15 | 1 |
| 4.10 | `INT` | Integrations: API, CLI, CI/CD, IDE, Notifications | 6 | 1 | 2 | 2 | 1 |
| 4.11 | `GATE` | Quality Gates in CI/CD | 1 | 1 | 0 | 0 | 0 |
| 4.12 | `AUD` | Audit and Diagnostics | 10 | 5 | 2 | 1 | 2 |
| 4.13 | `OPS` | Storage, Updates, and Backup | 3 | 1 | 2 | 0 | 0 |
| 4.14 | `LIC` | Licensing and Constraint Visibility | 2 | 1 | 0 | 0 | 1 |
| 4.15 | `L10N` | Localization | 1 | 0 | 1 | 0 | 0 |
| 4.16 | `AI` | AI/ML Features | 3 | 0 | 0 | 3 | 0 |
| — | **Total (func.)** | **Functional requirements (1..148)** | **148** | **19** | **30** | **63** | **36** |
| 5 | `QUAL` | Analysis quality and KotlinMeter (separate block) | 8 | 1 | 1 | 6 | 0 |

Priorities among the 148 functional requirements: `must` — **39**, `should` — **34**, `may` — **75**.
Open gaps (`gap`) in functional requirements: **63** (`must` — **3**, `should` — **22**). Separate analysis-quality block (`QUAL`) gaps: **6**.

---

## 4. Functional Requirements (148, Following the Jet Methodology Structure)

### 4.1. General Requirements and Architecture (`ARCH`, 7)

In the source methodology this block assumes a packaged server product with a web console and a commercial license. For an open CI pipeline, priority shifts to reproducible runs on Linux runners, transparent open-source licensing, and clear reports without requiring a permanent server. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-ARCH-001` | 1 | **Support for documented operating systems.** Tools and scripts must run reproducibly on explicitly listed operating systems and architectures (Linux x86_64 and ARM64) with requirements documented. | `must` | `partial` | tools.lock.yaml, scripts/install-tools.sh, install-stage2-tools.sh (Linux amd64/arm64; no distro matrix) (`stage1`) | Run installation and `make test` on an Ubuntu CI runner (amd64); verify both architectures exist in `tools.lock.yaml`. |
| `DSP-ARCH-002` | 2 | **Public licensing model documentation.** Public documentation states the pipeline license and usage terms for every external scanner and rule pack. _Adaptation:_ Replaces commercial pricing tiers with an OSS license compatibility matrix and excluded-pack list. | `must` | `covered` | LICENSE (Apache-2.0), NOTICE, README.md, tools.lock.yaml (`stage1`) | `README.md` and `NOTICE` list licenses for all 7 scanners, the rule pack, and excluded items. |
| `DSP-ARCH-003` | 3 | **Operational and compatibility constraints.** Technical and licensing limits are explicitly stated: external dependencies, environment requirements, and redistribution bans on non-free rule packs. _Adaptation:_ Commercial LoC/seat quotas are replaced by honest licensing and technical constraints. | `must` | `covered` | README.md, NOTICE, .forgejo/workflows/devsecops-stage1.yml (`stage1`) | Review constraint notes in `README.md` (AikidoSec rule coverage, excluded packs, Forgejo tool prerequisites). |
| `DSP-ARCH-004` | 4 | **Containerized delivery.** Official container image or `docker-compose` bundle containing pinned scanners for zero-setup execution. _Adaptation:_ Stage 1/2 distribute SHA-256 verified installers and CI workflows; a prebuilt image improves portability and offline runs. | `should` | `gap` | Not implemented (bash installers only) (`planned`) | Build and run container with preloaded binaries and cache against a test repo offline. |
| `DSP-ARCH-005` | 5 | **Kubernetes deployment.** Ready-to-use Helm chart or manifests to run server-side analysis components in Kubernetes without manual edits. _Adaptation:_ The CI pipeline needs no always-on server; relevant only when adding DefectDojo or Dependency-Track. | `may` | `N/A-by-design` | No server layer in the CI-only architecture (`N/A`) | Revisit when introducing a server-side findings registry. |
| `DSP-ARCH-006` | 6 | **Separation of orchestrator and scan workers.** Architecture scales scan execution independently from the control plane via separate workers. _Adaptation:_ GitHub Actions / Forgejo Actions runners act as orchestrator and worker pool; no custom scan agents are built. | `should` | `partial` | .github/workflows/devsecops-stage1.yml, .forgejo/workflows/devsecops-stage1.yml (CI runner pool) (`stage1`) | Two independent repositories execute the reusable workflow concurrently on separate runners with no shared state. |
| `DSP-ARCH-007` | 7 | **Centralized web UI for project status and metrics.** Single console showing projects, recent scan outcomes, and aggregate vulnerability statistics. _Adaptation:_ In Stage 1/2 the Actions tab / Job Summary and artifacts cover basic visibility; a full console belongs to a future aggregation layer. | `should` | `gap` | CI Markdown Summary only (no centralized UI) (`planned`) | After connecting a registry (e.g., DefectDojo), its home page displays projects, latest scan status, and severity rollups. |

### 4.2. Project Management (`PROJ`, 7)

In the repository-centric model, the unit of analysis is a Git repository carrying a local `.devsecops/policy.yaml`. No central project catalog is required at the initial stages: configuration lives alongside the code. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-PROJ-001` | 8 | **Create, edit, and remove projects.** Ability to onboard a repository, update its security settings, and retire it from scanning. _Adaptation:_ Done declaratively via Git: add a caller workflow and `.devsecops/policy.yaml` instead of web-UI forms. | `must` | `partial` | .github/workflows/devsecops-stage1.yml, .devsecops/policy.yaml (declarative, no central catalog) (`stage1`) | Onboard a test repository with workflow + policy, verify CI runs, and verify removal on revert. |
| `DSP-PROJ-002` | 9 | **Search and filter project list.** Quick lookup and filtering across projects by language, branch, scan status, and priority. _Adaptation:_ In a CI-only setup, projects live in the Git forge org without a unified language/priority catalog. | `may` | `gap` | Not available outside the Git forge UI (`planned`) | When adding a findings registry, filter projects by stack tags, branch, and last scan status. |
| `DSP-PROJ-003` | 10 | **Configure per-project scan parameters.** Manage enabled scanners, blocking thresholds, path exclusions, owner, and priority in a versioned config file. | `must` | `partial` | policy/default-policy.yaml, policy/stage2-ts-iac-policy.yaml, scripts/sarif_gate.py (no group, priority, or language fields) (`stage1`) | `sarif_gate.py` unit tests verify `enabled`, `warn_at`, `block_at`, `ignore_repo_license_files`, and exception `path` globs. |
| `DSP-PROJ-004` | 11 | **Project change and scan history.** Chronological record of scans and configuration edits tied to author, timestamp, and commit. _Adaptation:_ Split between Git history for policy changes and CI run history; no separate project history page required. | `must` | `partial` | Git history for `.devsecops/policy.yaml` + Actions run log (no unified filterable console) (`stage1`) | Policy changes appear in `git log` with author, and scan results remain recorded in Actions history. |
| `DSP-PROJ-005` | 12 | **Fetch code from Git repositories.** Automated checkout of source trees and, for secret scanning, full commit history from Git. | `must` | `covered` | .github/workflows/devsecops-stage1.yml (`fetch-depth: 0` for `betterleaks_mode: git`), scripts/run-local.sh (`stage1`) | CI self-scan runs with `--betterleaks-mode git` on a full clone and scans commit history. |
| `DSP-PROJ-006` | 13 | **Scan local directories and files.** Run the full check suite locally against any directory without sending source code to external services. | `must` | `covered` | scripts/run-local.sh (`--target`), scripts/run-stage2.sh (`--target`), Makefile (`stage1`) | Local `run-local.sh --target <dir>` produces all 3 SARIF reports, `merged.sarif`, `gate-report.json`, and `summary.md` (archives are not auto-extracted). |
| `DSP-PROJ-007` | 14 | **Branch selection and path exclusions.** Trigger scans on chosen branches/PRs and exclude test or generated paths from gating. | `must` | `partial` | CI branch triggers, `.betterleaksignore`, `path` glob in gate `exceptions` (no shared `exclude_paths` across all scanners) (`stage1`) | `path`-scoped exception suppresses a finding until `expires`; branch triggers are configured in caller workflow. |

### 4.3. Supported Languages (Kotlin Mandatory) (`LANG`, 41)

The 41-language list is mapped to the target `mess.systems` stack. **Kotlin** is marked mandatory (`must`), primary service languages (Java, Go, Python, TypeScript, JavaScript, SQL) as `should`, and rare or legacy stacks as `may` or out of scope for the reference set. Key fact of the current build: the `Opengrep v2.2.0` binary can parse 30+ languages, yet the pinned `AikidoSec/opengrep-rules` pack (commit `7ac79affecf709eb7263a243b518a417cd7e0ab2`) ships only **2 YAML workflow rules**. Application-code SAST for these languages is therefore honestly marked `gap`, even when lockfile SCA is already available separately. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-LANG-001` | 15 | **1C support.** Checking 1C repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Include only on explicit request with a license-compatible OSS engine. |
| `DSP-LANG-002` | 16 | **ABAP support.** Checking ABAP repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-003` | 17 | **Apex support.** Checking Apex repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-004` | 18 | **ASP support.** Checking ASP repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Legacy stack, outside target scope (`N/A`) | Not planned for the open template. |
| `DSP-LANG-005` | 19 | **ASP.NET support.** Checking ASP.NET repositories using rules under a compatible open-source license. | `may` | `gap` | Opengrep CLI without C#/ASP.NET rules (`planned`) | Add open-licensed rules and test cases. |
| `DSP-LANG-006` | 20 | **C support.** Checking C repositories using rules under a compatible open-source license. | `may` | `gap` | Opengrep CLI without C rules (`planned`) | Add MIT/Apache-2.0 rules or a dedicated linter. |
| `DSP-LANG-007` | 21 | **C++ support.** Checking C++ repositories using rules under a compatible open-source license. | `may` | `gap` | Opengrep CLI without C++ rules (`planned`) | Add open rules or cppcheck with a SARIF converter. |
| `DSP-LANG-008` | 22 | **C# support.** Checking C# repositories using rules under a compatible open-source license. | `may` | `gap` | Opengrep CLI without C# rules (`planned`) | Add license-checked open rules. |
| `DSP-LANG-009` | 23 | **COBOL support.** Checking COBOL repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-010` | 24 | **Dart support.** Checking Dart repositories using rules under a compatible open-source license. | `may` | `gap` | Opengrep CLI without Dart rules (`planned`) | Evaluate only if Dart/Flutter repos appear. |
| `DSP-LANG-011` | 25 | **Delphi support.** Checking Delphi repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-012` | 26 | **Go support.** Checking Go repositories using rules under a compatible open-source license. | `should` | `gap` | Opengrep CLI present, no Go rules; `osv-scanner` covers `go.sum` (SCA) (`planned`) | Add distributable Go rules and/or `gosec` (Apache-2.0) with SARIF output; run against benchmark. |
| `DSP-LANG-013` | 27 | **Groovy support.** Checking Groovy repositories using rules under a compatible open-source license. | `may` | `gap` | No Gradle/Groovy build script rules (`planned`) | Evaluate build-script rules alongside JVM stack. |
| `DSP-LANG-014` | 28 | **HTML5 support.** Checking HTML5 repositories using rules under a compatible open-source license. | `may` | `gap` | Opengrep CLI without HTML5 rules (`planned`) | Check XSS/CSP anti-patterns using open rules. |
| `DSP-LANG-015` | 29 | **Java support.** Checking Java repositories using rules under a compatible open-source license. | `should` | `gap` | Opengrep CLI present, no Java rules; bytecode not analyzed (`planned`) | Add distributable rules plus SpotBugs + Find Security Bugs (LGPL) with SARIF output. |
| `DSP-LANG-016` | 30 | **Java for Android support.** Checking Java for Android repositories using rules under a compatible open-source license. | `may` | `gap` | No mobile rules or manifest checks (`planned`) | Only if Android repositories are onboarded. |
| `DSP-LANG-017` | 31 | **JavaScript support.** Checking JavaScript repositories using rules under a compatible open-source license. | `should` | `gap` | Opengrep CLI present, no AikidoSec JS rules; lockfile SCA in Stage 2 (`planned`) | Add MIT/Apache-2.0 JS rules and test XSS/command injection. |
| `DSP-LANG-018` | 32 | **JSP support.** Checking JSP repositories using rules under a compatible open-source license. | `may` | `gap` | No JSP rules (`planned`) | Only if legacy Java web repos are onboarded. |
| `DSP-LANG-019` | 33 | **Kotlin support (mandatory).** Priority static checking of Kotlin projects (JVM/Ktor/Spring/Gradle) using distributable rules and bytecode analysis covering common weakness classes (injections, SSRF, path traversal, secrets, unsafe deserialization, and TLS). _Adaptation:_ Mandatory priority for the mess.systems stack. | `must` | `gap` | Mandatory language. Opengrep parses Kotlin and `osv-scanner` checks `gradle.lockfile` (SCA), but there are 0 Kotlin SAST rules and no JVM bytecode analysis (`planned`) | Stage 3 decision: SpotBugs + Find Security Bugs + own Apache-2.0 rules, verified on KotlinMeter with separate TPR and FPR. |
| `DSP-LANG-020` | 34 | **LotusScript support.** Checking LotusScript repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-021` | 35 | **Lua support.** Checking Lua repositories using rules under a compatible open-source license. | `may` | `gap` | No Lua rules (`planned`) | Add if Nginx/OpenResty scripting requires it. |
| `DSP-LANG-022` | 36 | **Objective-C support.** Checking Objective-C repositories using rules under a compatible open-source license. | `may` | `gap` | No Objective-C rules (`planned`) | Only if Apple client apps are added. |
| `DSP-LANG-023` | 37 | **Pascal support.** Checking Pascal repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-024` | 38 | **Perl support.** Checking Perl repositories using rules under a compatible open-source license. | `may` | `gap` | No Perl rules (`planned`) | Low priority for current stack. |
| `DSP-LANG-025` | 39 | **PHP support.** Checking PHP repositories using rules under a compatible open-source license. | `may` | `gap` | Opengrep CLI present, no PHP rules (`planned`) | Add open rules if PHP repos appear. |
| `DSP-LANG-026` | 40 | **PL/SQL support.** Checking PL/SQL repositories using rules under a compatible open-source license. | `may` | `gap` | No PL/SQL rules (`planned`) | Only when targeting Oracle DB. |
| `DSP-LANG-027` | 41 | **Python support.** Checking Python repositories using rules under a compatible open-source license. | `should` | `gap` | Opengrep CLI present, no Python rules; `osv-scanner` covers `poetry.lock`/`uv.lock` (SCA) (`planned`) | Add distributable Python rules and/or `Bandit` (Apache-2.0) with SARIF output; validate on a sample project. |
| `DSP-LANG-028` | 42 | **RPG support.** Checking RPG repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-029` | 43 | **Ruby support.** Checking Ruby repositories using rules under a compatible open-source license. | `may` | `gap` | Opengrep CLI present, no Ruby rules (`planned`) | Add open rules or Brakeman if Ruby repos appear. |
| `DSP-LANG-030` | 44 | **Rust support.** Checking Rust repositories using rules under a compatible open-source license. | `may` | `gap` | Opengrep CLI present, no Rust rules; `osv-scanner` covers `Cargo.lock` (SCA) (`planned`) | Add rules for `unsafe`/command injection plus `Cargo.lock` SCA. |
| `DSP-LANG-031` | 45 | **Scala support.** Checking Scala repositories using rules under a compatible open-source license. | `may` | `gap` | Opengrep CLI without Scala rules; no JVM bytecode analysis (`planned`) | Partially addressed by the planned JVM bytecode analyzer. |
| `DSP-LANG-032` | 46 | **Solidity support.** Checking Solidity repositories using rules under a compatible open-source license. | `may` | `gap` | No smart-contract analysis (`planned`) | Outside current backend/AI focus. |
| `DSP-LANG-033` | 47 | **SQL support.** Checking SQL repositories using rules under a compatible open-source license. | `should` | `gap` | No SAST rules for SQL files or dynamic queries (`planned`) | Add injection and privilege rules for SQL migrations and query builders. |
| `DSP-LANG-034` | 48 | **Swift support.** Checking Swift repositories using rules under a compatible open-source license. | `may` | `gap` | No Swift rules (`planned`) | Only if iOS/macOS apps are added. |
| `DSP-LANG-035` | 49 | **T-SQL support.** Checking T-SQL repositories using rules under a compatible open-source license. | `may` | `gap` | No T-SQL rules (`planned`) | Only when targeting MS SQL Server. |
| `DSP-LANG-036` | 50 | **TypeScript support.** Checking TypeScript repositories using rules under a compatible open-source license. | `should` | `gap` | Opengrep CLI present, no AikidoSec TS rules; lockfile SCA (`bun.lock`/`package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`) in Stage 2 (`planned`) | Add distributable TS rules and validate on a real TS/Bun repo with separate FP tracking. |
| `DSP-LANG-037` | 51 | **VBA support.** Checking VBA repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-038` | 52 | **VB.NET support.** Checking VB.NET repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-039` | 53 | **VBScript support.** Checking VBScript repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-040` | 54 | **Visual Basic 6.0 support.** Checking Visual Basic 6.0 repositories using rules under a compatible open-source license. | `may` | `N/A-by-design` | Outside the mess.systems stack (`N/A`) | Out of scope for the reference pipeline. |
| `DSP-LANG-041` | 55 | **Vyper support.** Checking Vyper repositories using rules under a compatible open-source license. | `may` | `gap` | No smart-contract analysis (`planned`) | Outside current focus. |

### 4.4. Static Analysis Capabilities (`SAST`, 19)

Requirements for analysis depth, custom rules, configuration scanning, and vulnerability flow reporting. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-SAST-001` | 56 | **Incremental change analysis.** Mode that scans only changed files or the Pull Request diff to speed up developer feedback. | `should` | `gap` | `run-local.sh` and `run-stage2.sh` always scan the full directory (`planned`) | Compare runtime and completeness against baseline/diff mode; new findings in touched files must never be dropped. |
| `DSP-SAST-002` | 57 | **Explicit scan phase (pre-build vs build-time).** Documented model stating which checks run directly on source (no build) and which require compilation (bytecode). | `must` | `covered` | README.md, .github/workflows/devsecops-stage1.yml, scripts/run-local.sh, scripts/run-stage2.sh (pre-build mode) (`stage1`) | All current scanners execute directly on source without compilation and are documented in README. |
| `DSP-SAST-003` | 58 | **Single-pass polyglot scanning.** One pipeline run processes mixed repositories (code, shell, Dockerfile, workflows, dependencies) into a unified report. | `must` | `partial` | `run-local.sh` (Stage 1) + `run-stage2.sh` (Stage 2: 7 scanners → single `merged.sarif`), though app-code SAST rules are still missing (`stage2`) | Running on a mixed TS/Bun + Dockerfile + shell + GH Actions repository emits one `merged.sarif` containing all tools. |
| `DSP-SAST-004` | 59 | **Pattern and signature matching.** Detect risky constructs, secrets, and misconfigurations via syntactic patterns and regex rules. | `must` | `partial` | Opengrep v2.2.0 (2 AikidoSec YAML rules), betterleaks v2.0.3, hadolint, shellcheck, zizmor (`stage1`) | Synthetic fixtures trigger unsafe workflow (Opengrep/zizmor), test key (betterleaks), shell issue (shellcheck), and Dockerfile issue (hadolint). |
| `DSP-SAST-005` | 60 | **Control-flow analysis (CFG).** Account for branches, guards, and unreachable paths to reduce noise on dead code. | `should` | `gap` | Claimed in Opengrep engine, not verified with rules and tests on target languages (`planned`) | Negative unreachable-branch checks in KotlinMeter produce zero false positives. |
| `DSP-SAST-006` | 61 | **Taint analysis with data-flow trace.** Track untrusted input from source to dangerous sink while preserving intermediate steps in SARIF (`codeFlows`). | `must` | `gap` | Supported by Opengrep engine, unused by AikidoSec rules (0 app-code rules) and unverified (`planned`) | Positive KotlinMeter case emits a finding carrying the source → sink chain in SARIF `codeFlows`. |
| `DSP-SAST-007` | 62 | **Alias and variable reassignment tracking.** Follow values reliably across reassignments, fields, and references inside a function. | `should` | `gap` | Unverified on target-stack rules (`planned`) | Dedicated aliasing/object-wrapper case in KotlinMeter is consistently detected. |
| `DSP-SAST-008` | 63 | **Constant propagation.** Track known constant strings so fixed safe literals are separated from dynamic external input. | `should` | `gap` | Unverified on target-stack rules (`planned`) | Paired positive (dynamic) and negative (constant) benchmark cases are cleanly separated. |
| `DSP-SAST-009` | 64 | **Type propagation and resolution.** Use type information (notably for Kotlin/Java/Go/TS) to recognize dangerous APIs and sanitizers precisely. | `should` | `gap` | No typed analyzer integrated yet (SpotBugs/FindSecBugs deferred to Stage 3) (`planned`) | Two classes exposing identically named methods (unsafe vs safe) are distinguished without false positives. |
| `DSP-SAST-010` | 65 | **Configuration and IaC scanning.** Check Dockerfiles, GitHub Actions YAML workflows, shell scripts, Kubernetes/Helm manifests, Terraform, and (where feasible) Nix. | `must` | `partial` | Trivy misconfig (Stage 1), hadolint + shellcheck + zizmor (Stage 2); Nix uncovered, Forgejo workflows not checked by zizmor (`stage2`) | `run-stage2.sh` flags common insecure patterns in Dockerfile, `.sh`, and `.github/workflows/*.yml`. |
| `DSP-SAST-011` | 66 | **Inter-file and inter-procedural analysis.** Resolve calls and data flows across functions, classes, and separate files (including call graphs). | `must` | `gap` | Opengrep v2.2.0 inter-file mode is neither enabled nor measured; SpotBugs not yet connected (`planned`) | Source in file A → helper → sink in file B case in KotlinMeter is detected with inter-file mode enabled. |
| `DSP-SAST-012` | 67 | **Bytecode and packaged artifact analysis.** Inspect compiled JVM artifacts (`.jar`/`.class`) or container images for issues missed at raw AST level. | `should` | `gap` | Trivy `fs` inspects metadata/packages only; no JVM bytecode analyzer integrated (`planned`) | Running SpotBugs + Find Security Bugs on a built Kotlin/JVM JAR feeds SARIF into the shared gate. |
| `DSP-SAST-013` | 68 | **DAST correlation with SAST findings.** Correlate dynamic web scan results with static findings. _Adaptation:_ Outside the static reference pipeline; may be added as a separate stage. | `may` | `N/A-by-design` | Separate tool class (DAST outside SAST pipeline) (`N/A`) | If DAST (e.g., OWASP ZAP) is added later, correlate findings by URL/CWE inside a shared registry. |
| `DSP-SAST-014` | 70 | **Custom rules, packs, and policies.** Support custom rules (including skills/MCP checks), versioned packs, and compliance policy files. | `must` | `partial` | `policy/*.yaml` works in `sarif_gate.py`; `rules/` holds only `.gitkeep` (no custom Apache-2.0 rules yet) (`stage1`) | Adding one custom Apache-2.0 rule under `rules/` is picked up by `run-local.sh` and evaluated by the gate. |
| `DSP-SAST-015` | 71 | **Severity normalization and external taxonomies (CWE/CVE/CVSS/KEV).** Normalize severities across tools and preserve CVE, CWE, CVSS, and (when available) KEV identifiers. | `must` | `partial` | `sarif_gate.py` normalizes `unknown..critical` and CVSS scores; no CISA KEV enrichment or unified CWE map across all tools (`stage1`) | `test_sarif_gate.py` verifies CVSS normalization and thresholds; `gate-report.json` stores `rule_id` and normalized severity. |
| `DSP-SAST-016` | 72 | **Remediation guidance and knowledge links.** Attach a clear risk explanation and rule/remediation documentation link to every finding. | `should` | `partial` | Upstream text/`helpUri` forwarded from Trivy, osv-scanner, hadolint, shellcheck, zizmor, and Opengrep; no internal KB (`stage1`) | `merged.sarif` retains `rules[].helpUri` and `message.text` from each scanner. |
| `DSP-SAST-017` | 73 | **Source location and finding details.** Show normalized file path, line number, and summary description in reports and Git forge uploads. | `must` | `partial` | `sarif_gate.py` outputs repo-relative path, line, and summary in `summary.md` and `gate-report.json` (no inline code snippet in Summary) (`stage1`) | `summary.md` and `merged.sarif` include normalized relative paths and line numbers. |
| `DSP-SAST-018` | 74 | **Preserve data-flow traces (`codeFlows`).** Retain taint traces and call graphs losslessly when merging SARIF files across scanners. | `should` | `partial` | `sarif_gate.py` preserves raw `results` objects in `merged.sarif`, though `summary.md` does not render traces (`stage1`) | Input SARIF containing `codeFlows` exits `sarif_gate.py` with `codeFlows` intact in `merged.sarif`. |
| `DSP-SAST-019` | 75 | **Annotations, justifications, and navigation.** Attach rationale, owner, and expiration date to finding decisions with clear referencing. | `should` | `partial` | `exceptions` in `.devsecops/policy.yaml` enforce `id`, `tool`, `rule_id`, `reason`, `expires`, plus optional `owner` (`stage1`) | Policy missing `reason` or containing an invalid `expires` date exits with code `2`. |

### 4.5. Scan Types: SCA Reachability (`SCA`, 1)

Correlating known vulnerabilities in third-party dependencies with whether the application actually invokes the vulnerable API. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-SCA-001` | 69 | **Static reachability enrichment for SCA findings.** Enrich vulnerable dependency results (Trivy, OSV-Scanner) with call-graph evidence showing whether application code invokes the vulnerable API. | `should` | `gap` | Trivy and `osv-scanner v2.8.1` report lockfile CVEs without call-graph reachability (`planned`) | Fixture with two vulnerable dependencies (one called, one unused) yields distinct reachability statuses. |

### 4.6. Scan Execution Management (`SCAN`, 5)

In the CI model, scheduling, queues, concurrency, and job cancellation rely on native GitHub Actions and Forgejo Actions primitives rather than a bespoke scanner scheduler. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-SCAN-001` | 76 | **Scan run lifecycle.** Support manual, PR/push, cancel, rerun, and status tracking for each scan execution. _Adaptation:_ Provided by GitHub Actions / Forgejo Actions wrapping the reusable workflow. | `must` | `partial` | .github/workflows/devsecops-stage1.yml (no Stage 2 reusable workflow yet; Forgejo untested live) (`stage1`) | Verify trigger, cancel, and rerun on Stage 1 in GitHub Actions; repeat for Stage 2 once workflow exists. |
| `DSP-SCAN-002` | 77 | **Scheduled scans.** Periodic (nightly/weekly) scans to catch newly disclosed CVEs and expired exceptions even without commits. | `should` | `gap` | Caller workflow examples in README include only `pull_request` and `push` (no `schedule`) (`planned`) | Scheduled caller workflow detects both new dependency CVEs and expired `expires` entries. |
| `DSP-SCAN-003` | 78 | **Queueing and run priorities.** Order scans under load and throttle concurrent runs on the same branch. _Adaptation:_ Delegated to CI `concurrency` controls and runner queues. | `may` | `N/A-by-design` | Handled by GitHub Actions / Forgejo Actions queues (`N/A`) | Caller workflows can configure `concurrency` to cancel superseded PR runs. |
| `DSP-SCAN-004` | 79 | **Parallel scan execution.** Run independent repositories or individual scanners concurrently to keep CI fast. | `should` | `partial` | Repositories run in parallel on separate runners; scanners inside `run-local.sh` and `run-stage2.sh` run sequentially (`stage1`) | Measure wall-time: Stage 2 finishes in seconds on TS/IaC repos; split slow scanners into parallel jobs as needed. |
| `DSP-SCAN-005` | 80 | **Dequeuing and reordering jobs.** Cancel stale or stalled jobs and adjust execution order. _Adaptation:_ Handled natively by the CI platform UI and API. | `may` | `N/A-by-design` | Handled by GitHub Actions / Forgejo Actions (`N/A`) | Verify cancellation of an in-flight run via Git forge UI/API. |

### 4.7. Results and Triage Management (`RES`, 4)

Handling finding lifecycle: marking exceptions, carrying decisions across branches, bulk updates, and filtering. The current CI pipeline implements declarative YAML exceptions with a mandatory expiration date; an interactive registry belongs to a future optional layer. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-RES-001` | 81 | **Triage, statuses, and custom attributes.** Mark findings as false positive or accepted risk with rationale, owner, and review deadline. | `must` | `partial` | `exceptions` in `policy/*.yaml` (enforced by `sarif_gate.py`; no `in_progress`/`fixed` workflow states outside Git) (`stage1`) | Active exception marks finding `suppressed`; expired exception always exits `1`. |
| `DSP-RES-002` | 82 | **Carry over triage decisions and baseline across branches.** Preserve prior triage decisions across commits and branches without re-triaging existing issues. | `must` | `partial` | Exceptions keyed by `(tool, rule_id, path)` survive rebuilds, but there is no fingerprint baseline or new-only gate mode (`planned`) | After moving lines during refactor, a previously triaged finding stays silent while a new finding from the same rule blocks merge. |
| `DSP-RES-003` | 83 | **Bulk status updates.** Update decisions across a group of related findings in one action. _Adaptation:_ Partially handled via `path` globs in policy YAML; no batch UI exists. | `should` | `gap` | No bulk triage UI/CLI (optional findings registry layer) (`planned`) | In an optional registry (DefectDojo), update a batch of findings in a single operation. |
| `DSP-RES-004` | 84 | **Search, filter, group, and sort findings.** Slice findings by severity, tool, rule, file, status, and CWE. | `should` | `partial` | `gate-report.json` and `summary.md` group counts by tool and status; no interactive CWE/language filter UI (`stage1`) | Downstream script filters `gate-report.json` by `tool`, `severity`, `rule_id`, and `blocked`/`warned`/`suppressed`. |

### 4.8. IAM Integration and Role Model (`IAM`, 17)

The source methodology specifies a full accounts, passwords, sessions, and RBAC subsystem inside an enterprise SAST server. **Adaptation for a CI-only pipeline:** `devsecops-pipeline` stores no user accounts and runs no web application — repository access, secrets, branch protection, and exception approval are delegated to the Git forge (GitHub or Forgejo). Most items are therefore marked `N/A-by-design` for `stage1`/`stage2`. They return as `should`/`planned` only if a centralized findings registry (such as DefectDojo behind an external SSO proxy) is added later. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-IAM-001` | 85 | **External SSO/IAM integration.** Single sign-on and role mapping from a corporate directory (OIDC/SAML/LDAP). _Adaptation:_ Authentication is delegated to the Git forge in the CI-only pipeline; becomes `should` if a central findings registry is deployed (OSS DefectDojo needs an external SSO proxy). | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo (`N/A`) | If deploying a central registry, verify login via external OIDC/SSO proxy. |
| `DSP-IAM-002` | 86 | **Multiple concurrent SSO/IAM providers.** Support two or more identity providers at the same time. _Adaptation:_ Not required for a CI-only pipeline. | `may` | `N/A-by-design` | Outside CI pipeline scope (`N/A`) | Revisit only for a multi-tenant server deployment. |
| `DSP-IAM-003` | 87 | **Individual user accounts.** Attribute actions and policy edits to named individuals rather than shared accounts. _Adaptation:_ Provided by personal Git forge accounts and signed commits. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo (`N/A`) | Verify in repo settings that `.devsecops/policy.yaml` changes land on `main` only via authored PRs. |
| `DSP-IAM-004` | 88 | **Password complexity and rotation policy.** Password rules for local web-UI accounts. _Adaptation:_ No local password database exists. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo / SSO (`N/A`) | Not applicable to CI-only scripts; revisit if deploying a server UI. |
| `DSP-IAM-005` | 89 | **Secure credential storage.** Never store plaintext passwords or tokens in code, configs, or reports. _Adaptation:_ Reframed for CI as banning committed secrets and running workflows with minimal permissions (`permissions: contents: read`). | `must` | `covered` | .github/workflows/devsecops-stage1.yml (`contents: read`), betterleaks v2.0.3 (plus scrubbing in `betterleaks_to_sarif.py`) (`stage1`) | Workflow declares `contents: read`; `test_betterleaks_to_sarif.py` verifies unredacted values are scrubbed before writing SARIF. |
| `DSP-IAM-006` | 90 | **User session management.** Timeouts and revocation for web-UI sessions. _Adaptation:_ No sessions managed by the pipeline. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo (`N/A`) | Not applicable to a CI-only pipeline. |
| `DSP-IAM-007` | 91 | **Role-based access control (RBAC).** Gate scan triggers, report access, and exception edits by role. _Adaptation:_ Implemented via Git forge permissions (`read`/`write`/`maintain`, CODEOWNERS for `.devsecops/policy.yaml`). | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo (branch protection, CODEOWNERS) (`N/A`) | Blueprint recommends protecting `.devsecops/policy.yaml` with CODEOWNERS. |
| `DSP-IAM-008` | 92 | **Built-in roles.** Predefined viewer, developer, AppSec, and admin roles. _Adaptation:_ Mapped to standard Git forge roles. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo (`N/A`) | Not applicable to a CI-only pipeline. |
| `DSP-IAM-009` | 93 | **Custom roles.** Create bespoke roles matching organizational structure. _Adaptation:_ Outside CI pipeline scope; relevant only for a server registry. | `may` | `N/A-by-design` | Outside CI pipeline scope (`N/A`) | Not applicable to a CI-only pipeline. |
| `DSP-IAM-010` | 94 | **Granular permission configuration.** Assign fine-grained permissions for reading, scanning, and approving exceptions. _Adaptation:_ Managed via repository permissions, branch protection, and PR approval rules. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo (`N/A`) | Not applicable to a CI-only pipeline. |
| `DSP-IAM-011` | 95 | **Function-level access separation.** Prevent unprivileged users from weakening thresholds or extending exception expirations. _Adaptation:_ Enforced via protected `main` branch and mandatory review on `.devsecops/policy.yaml`. | `should` | `partial` | Expected in consumer repo (Git branch protection / CODEOWNERS; currently documented only) (`planned`) | `apply-devsecops-baseline` checklist verifies policy file protection against unreviewed edits. |
| `DSP-IAM-012` | 96 | **User groups.** Organize members into teams or departments for access administration. _Adaptation:_ Delegated to Git forge organization teams. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo Teams (`N/A`) | Not applicable to a CI-only pipeline. |
| `DSP-IAM-013` | 97 | **Group-level role assignment.** Grant permissions to teams rather than individual users. _Adaptation:_ Delegated to Git forge teams. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo Teams (`N/A`) | Not applicable to a CI-only pipeline. |
| `DSP-IAM-014` | 98 | **Project-to-group binding.** Associate repositories with owning teams. _Adaptation:_ Delegated to Git forge teams; exceptions optionally carry an `owner` field. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo (optional `owner` in exceptions) (`N/A`) | Not applicable to a CI-only pipeline. |
| `DSP-IAM-015` | 99 | **Project-level access isolation.** Contributors view reports and artifacts only for repositories they can access. _Adaptation:_ Inherited from GitHub/Forgejo repository visibility (CI artifacts are never uploaded externally). | `must` | `covered` | Actions artifact access inherits repository visibility (`stage1`) | Workflow contains no upload step targeting external public hosts. |
| `DSP-IAM-016` | 100 | **Team-level access isolation.** Separate visibility of projects and exceptions between independent teams. _Adaptation:_ Delegated to Git forge; relevant if adding a shared registry. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo Teams (`N/A`) | Not applicable to a CI-only pipeline. |
| `DSP-IAM-017` | 101 | **Admin account suspension.** Promptly revoke access for departed or compromised members. _Adaptation:_ Performed centrally in the Git forge / SSO. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo / SSO (`N/A`) | Not applicable to a CI-only pipeline. |

### 4.9. Reporting, SARIF, and Dashboards (`REP`, 21)

In the minimal CI set, machine-readable artifacts (SARIF v2.1.0, JSON) and a concise Markdown summary for Pull Requests are mandatory. Compliance PDF/HTML reports and configurable dashboards belong to higher maturity stages. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-REP-001` | 102 | **Audience-specific reports (developer / AppSec / executive).** Concise PR summary, full technical artifact for triage, and rollup view for leadership. | `should` | `partial` | `summary.md` (PR) and `merged.sarif`/`gate-report.json` (AppSec) exist; no dedicated executive report (`stage1`) | Gate run generates `summary.md`, `gate-report.json`, and `merged.sarif` simultaneously. |
| `DSP-REP-002` | 103 | **Remediation progress and filtered reports.** Compare the current scan against the prior snapshot (new, fixed, suppressed) with filtered output. | `should` | `gap` | Each run emits a standalone snapshot without historical diffing (`planned`) | Baseline comparison reports `new`, `existing`, `resolved`, and `suppressed` counts. |
| `DSP-REP-003` | 104 | **Report templates.** Configurable report layouts without editing generator code. | `may` | `gap` | `summary.md` layout is hardcoded in `scripts/sarif_gate.py` (`planned`) | Verify template selection once a findings registry is introduced. |
| `DSP-REP-004` | 105 | **OWASP compliance rollup.** Map detected CWEs to OWASP Top 10 / ASVS categories. | `should` | `gap` | No CWE → OWASP mapping in `sarif_gate.py` (`planned`) | Synthetic SARIF with known CWEs groups findings cleanly into OWASP categories. |
| `DSP-REP-005` | 106 | **PCI DSS compliance rollup.** Tag and summarize findings against payment-card security requirements. | `may` | `gap` | Not implemented (`planned`) | Optional mapping when connected to an enterprise registry. |
| `DSP-REP-006` | 107 | **NIST compliance rollup.** Map checks to public NIST profiles (SSDF / CSF / AI RMF). | `may` | `gap` | Not implemented (`planned`) | Add mapping in the blueprint and reporting layer as compliance grows. |
| `DSP-REP-007` | 108 | **CWE/SANS Top 25 rollup.** Summarize exposure across the most common high-impact software weaknesses. | `should` | `gap` | Not generated yet (depends on CWE tags in rule packs) (`planned`) | Automated coverage and findings rollup for CWE Top 25. |
| `DSP-REP-008` | 109 | **GOST compliance rollup.** Cross-check secure-development practices for Russian enterprise adopters (GOST R 56939-2024, GOST R 71207-2024). _Adaptation:_ Requires a separate review of the full standards texts; absent from the current open pipeline. | `may` | `gap` | Not implemented (deferred until decision on full-text GOST review) (`planned`) | Verifiable traceability table mapping `DSP-*` IDs to standard clauses. |
| `DSP-REP-009` | 110 | **Custom compliance profile reports.** Generate summaries against arbitrary rule subsets or internal profiles. | `may` | `gap` | No declarative compliance profile layer (`planned`) | Filter report output by rule tag or policy profile. |
| `DSP-REP-010` | 111 | **Export reports to files and CI artifacts.** Save outputs to files and upload CI artifacts even when the gate fails. | `must` | `covered` | `scripts/sarif_gate.py`, `.github/workflows/devsecops-stage1.yml` (`if: always()` → upload-artifact) (`stage1`) | On gate failure (`exit 1`), `merged.sarif`, `gate-report.json`, and `summary.md` are still uploaded. |
| `DSP-REP-011` | 112 | **SARIF v2.1.0 format.** Uniform SARIF v2.1.0 output from every scanner and in the merged gate artifact. | `must` | `covered` | Opengrep, Trivy, hadolint, zizmor, osv-scanner (native); `betterleaks_to_sarif.py`, `shellcheck_to_sarif.py`; `merged.sarif` from `sarif_gate.py` (`stage1`) | Unit tests validate `$schema`, `version: 2.1.0`, and `runs` for converters and merged output. |
| `DSP-REP-012` | 113 | **JSON format.** Machine-readable gate summary (counts, exceptions, suppressed repo licenses, blocking findings). | `must` | `covered` | `scripts/sarif_gate.py` (`--json-out gate-report.json`) (`stage1`) | `gate-report.json` parses cleanly and contains verdict, per-tool rollups, and `suppressed_repo_licenses`. |
| `DSP-REP-013` | 114 | **XML format.** Export findings in XML (e.g., JUnit XML or compatible schemas). | `may` | `gap` | Not implemented (SARIF and JSON prioritized) (`planned`) | Add a converter from `merged.sarif` only if requested. |
| `DSP-REP-014` | 115 | **PDF format.** Printable report suitable for audits or external handoffs. | `may` | `gap` | Not implemented (Markdown/SARIF suffice for repo workflow) (`planned`) | Provide PDF export inside the optional findings registry. |
| `DSP-REP-015` | 116 | **HTML format.** Standalone browser-readable report requiring no server. | `may` | `gap` | Markdown (`summary.md`) exists; no static HTML generator (`planned`) | Render static HTML from `gate-report.json` / `merged.sarif` if needed. |
| `DSP-REP-016` | 117 | **CSV format.** Tabular export for external spreadsheet or analytics processing. | `may` | `gap` | Not implemented (trivially derivable from `gate-report.json`) (`planned`) | Add CSV exporter with formula-injection escaping. |
| `DSP-REP-017` | 118 | **SBOM CycloneDX format.** Emit a machine-readable Software Bill of Materials in CycloneDX for dependency and supply-chain tracking. | `should` | `gap` | Trivy supports CycloneDX, but `run-local.sh` and `run-stage2.sh` do not emit it yet; Syft not integrated (`planned`) | Pipeline emits a valid `sbom.cdx.json` CI artifact (later signed with `minisign`/`cosign`). |
| `DSP-REP-018` | 119 | **Excel (XLSX) format.** Export findings into a workbook for manual tracking. _Adaptation:_ Unnecessary in the open CI core; covered by CSV or a registry UI. | `may` | `N/A-by-design` | Out of scope for the CI core (`N/A`) | Handle on the findings registry side if needed. |
| `DSP-REP-019` | 120 | **Summary dashboards and statistics.** Visual summaries of finding counts, severities, trends, and project health. | `should` | `partial` | Markdown table in GitHub Step Summary (`summary.md`); no charts, trends, or cross-repo dashboard (`stage1`) | PR/run summary shows counts per tool for blocking, warning, and suppressed findings. |
| `DSP-REP-020` | 121 | **Customize built-in dashboards.** Choose widgets and filters on the overview page. | `may` | `gap` | No web console (`planned`) | Applies when deploying a centralized findings registry. |
| `DSP-REP-021` | 122 | **Create custom dashboards.** Build bespoke analytical views on top of stored metrics. | `may` | `gap` | No time-series or metrics store (`planned`) | Ingest `gate-report.json` and benchmark outputs into an external BI/monitoring tool. |

### 4.10. Integrations: API, CLI, CI/CD, IDE, Notifications (`INT`, 6)

External entry points and developer workflow hooks. CI policy checks (quality gates) appear next in Section 4.11. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-INT-001` | 123 | **Programmatic API for triggering scans and reading results.** Start scans and retrieve outputs programmatically from automation. _Adaptation:_ Covered by GitHub/Forgejo Actions API (`workflow_dispatch`, artifact downloads) plus stable JSON/SARIF schemas. | `should` | `partial` | GitHub/Forgejo Actions API + `gate-report.json`/`merged.sarif` (no standalone HTTP API) (`stage1`) | Retrieve the latest run status and `gate-report.json` via Git forge API. |
| `DSP-INT-002` | 124 | **Command-line interface (CLI).** Consistent terminal invocation for scanners and the gate on developer machines and CI. | `must` | `covered` | `scripts/run-local.sh`, `scripts/run-stage2.sh`, `scripts/sarif_gate.py`, `Makefile` (`stage1`) | `--help` and full local runs of `run-local.sh` / `run-stage2.sh` work without a CI runner. |
| `DSP-INT-003` | 125 | **CI/CD platform integration.** Reusable workflows for GitHub Actions and Forgejo Actions with SHA-pinned dependencies. | `must` | `partial` | .github/workflows/devsecops-stage1.yml (verified), .forgejo/workflows/devsecops-stage1.yml (untested live); no Stage 2 workflow yet (`stage1`) | Stage 1 GitHub Actions workflow is green on a live PR; Forgejo test and Stage 2 workflow remain. |
| `DSP-INT-004` | 127 | **IDE and local developer tooling integration.** Run checks pre-commit and browse findings inside editors (SARIF viewers). | `may` | `gap` | No pre-commit config or IDE guide yet (Opengrep/SARIF Viewer usable manually) (`planned`) | Documented pre-commit / local `make scan` setup and opening `merged.sarif` in an IDE. |
| `DSP-INT-005` | 128 | **Email notifications (SMTP).** Send alerts for critical findings and expired exceptions. _Adaptation:_ Git forge handles PR/Actions notifications; no embedded SMTP client needed. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo notifications (`N/A`) | Configure via repository notification settings or an external registry. |
| `DSP-INT-006` | 129 | **Issue-tracker integration.** Create and link remediation issues (GitHub/Forgejo Issues, Jira, etc.). | `may` | `gap` | No automated issue creation from blocking findings (`planned`) | Optional bot creates one consolidated issue linking the report (avoiding duplicates per run). |

### 4.11. Quality Gates in CI/CD (`GATE`, 1)

A single merge-time evaluation rule decoupled from individual scanner defaults. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-GATE-001` | 126 | **Blocking CI/CD quality gate.** Evaluate merged findings against declarative `warn_at`/`block_at` thresholds and exception expiry with deterministic exit codes (`0`/`1`/`2`), independent of scanner defaults. | `must` | `covered` | `scripts/sarif_gate.py`, `policy/default-policy.yaml`, `policy/stage2-ts-iac-policy.yaml` (`stage1`) | `tests/test_sarif_gate.py` verifies PASS (`0`), FAIL on blocking finding or expired exception (`1`), and ERROR on bad policy/SARIF/missing report (`2`). |

### 4.12. Audit and Diagnostics (`AUD`, 10)

In the CI model, human and admin activity audits live in the Git forge (commit history, PRs, Settings/Audit log), while the pipeline itself owns clear exit codes, failure diagnostics, and secret scrubbing across logs and reports. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-AUD-001` | 130 | **User activity audit trail.** Record who modified exceptions or settings and when. _Adaptation:_ Provided by Git commit history and Pull Requests. | `should` | `partial` | Git history and PRs (no standalone audit database) (`stage1`) | Every `.devsecops/policy.yaml` edit is traceable via commit and PR review. |
| `DSP-AUD-002` | 131 | **Administrator activity audit trail.** Track changes to permissions, CI secrets, and branch protection rules. _Adaptation:_ Maintained by the Git forge organization audit log. | `may` | `N/A-by-design` | Delegated to GitHub / Forgejo Audit Log (`N/A`) | Not applicable to CLI scripts; enforce via forge governance. |
| `DSP-AUD-003` | 132 | **Pipeline module event logging.** Clear progress output listing each scanner step, versions, and active policy. | `must` | `covered` | `scripts/run-local.sh`, `scripts/run-stage2.sh`, `scripts/sarif_gate.py` (`stage1`) | Logs print numbered stages (`[1/4]..[4/4]` / `[1/8]..[8/8]`) and the final gate verdict. |
| `DSP-AUD-004` | 133 | **Inbound request logging.** Log HTTP requests reaching a scan server. _Adaptation:_ No persistent HTTP server exists. | `may` | `N/A-by-design` | No HTTP server (`N/A`) | Not applicable to a CI-only pipeline. |
| `DSP-AUD-005` | 134 | **Scan lifecycle recording.** Capture timestamps, step outcomes, processed finding counts, and exception evaluation date. | `must` | `partial` | Actions logs record step start/finish; `gate-report.json` stores `today` and counts (no per-scanner durations in JSON) (`stage1`) | `gate-report.json` includes evaluation date, schema version, verdict, and per-tool breakdown. |
| `DSP-AUD-006` | 135 | **Secret masking in logs and reports.** Secrets never appear unredacted in stdout, JSON, SARIF, or Markdown summaries; live provider validation stays disabled. | `must` | `covered` | betterleaks `--validate=false --analyze=false --redact --silent`, scrubber in `scripts/betterleaks_to_sarif.py` (`stage1`) | `tests/test_betterleaks_to_sarif.py` verifies raw secrets are scrubbed before SARIF output. |
| `DSP-AUD-007` | 136 | **Forward events to external SIEM.** Export structured logs and scan summaries to external security monitoring. | `may` | `gap` | No built-in connector; external collection of `gate-report.json` is possible (`planned`) | Target-stage integration streams events from CI/registry into SIEM. |
| `DSP-AUD-008` | 137 | **Clear diagnostic notices.** Explicit messages when falling back to default policy, skipping missing targets, or emitting empty SARIF. | `must` | `covered` | .github/workflows/devsecops-stage1.yml (`::notice::`), `scripts/run-stage2.sh` (valid empty SARIF when no Dockerfile/`.sh`/lockfile exists) (`stage1`) | Missing project policy logs a notice confirming fallback to `default-policy.yaml`. |
| `DSP-AUD-009` | 138 | **Actionable configuration and input error messages.** Report line number and field context for invalid policy YAML, malformed SARIF, or bad CLI arguments. | `must` | `covered` | `scripts/sarif_gate.py` (`PolicyError` with line/context and exit code `2`) (`stage1`) | Unit tests for invalid YAML, missing fields, and bad dates return clear errors with exit code `2`. |
| `DSP-AUD-010` | 139 | **Diagnose scan failures.** When any scanner fails or omits its report, explicitly identify the tool and reason. | `must` | `covered` | `scripts/sarif_gate.py` (exit `2` on missing enabled-tool report), `set -euo pipefail` and `sha256sum` in installers (`stage1`) | Test with missing SARIF for an enabled tool names that tool and exits `2`. |

### 4.13. Storage, Updates, and Backup (`OPS`, 3)

Protecting scan artifacts, updating databases and tools in a controlled checksum-verified way, and recovering configuration. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-OPS-001` | 140 | **Protected storage for reports and rule packs.** Restrict access to scan artifacts and verify integrity of downloaded binaries and rules. | `must` | `partial` | SHA-256 verification for all scanners and rule archives in `tools.lock.yaml`; no release/SBOM signing (`minisign`/`cosign`) yet (`stage1`) | Tampered SHA-256 aborts `install-tools.sh` before execution; artifact signature verification planned. |
| `DSP-OPS-002` | 141 | **Controlled updates of scanners, DBs, and rules.** Predictable version pinning and vulnerability-DB updates (with offline flags and pinned rule commits). | `must` | `covered` | `tools.lock.yaml` (single version/SHA-256 lock), `--offline-trivy`, `--osv-offline`, `zizmor --offline` (`stage1`) | Version bumps happen via PR to `tools.lock.yaml`; offline flags complete without network access. |
| `DSP-OPS-003` | 142 | **Backup and recovery.** Recoverability of configuration, policies, exceptions, and scan records. _Adaptation:_ Code, policies, exceptions, and pipeline live in Git; database backups apply only if adding a server registry. | `should` | `partial` | Git repositories (policies/exceptions/lock file); no separate backup flow for Actions artifacts or a future registry (`stage1`) | Fresh clone reproduces all checks, rules, and thresholds identically. |

### 4.14. Licensing and Constraint Visibility (`LIC`, 2)

Commercial expiration and quota checks do not apply to an Apache-2.0 open-source pipeline, while full license transparency across all scanners and rule packs (including rejecting incompatible packs) is critical. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-LIC-001` | 143 | **License expiration display.** Track commercial license expiry dates. _Adaptation:_ All pipeline components use perpetual open-source licenses with no expiration. | `may` | `N/A-by-design` | Apache-2.0 / MIT / LGPL-2.1 / GPL-3.0 (perpetual OSS) (`N/A`) | Instead, the gate enforces `expires` on security exceptions. |
| `DSP-LIC-002` | 144 | **License constraints visibility.** Expose licenses for all bundled/downloaded tools plus warn about disallowed packages and dependency licenses. _Adaptation:_ Commercial usage quotas are replaced by OSS license transparency and target dependency license scanning. | `must` | `covered` | `NOTICE`, `README.md`, `tools.lock.yaml` + Trivy `--scanners license --license-full` (`stage1`) | `NOTICE` enumerates Stage 1 scanners; Trivy reports dependency licenses (ignoring only top-level `LICENSE`/`COPYING`/`NOTICE`). |

### 4.15. Localization (`L10N`, 1)

Multilingual UI matters for packaged commercial software; in an open GitHub repository, English remains the baseline for code and README while requirements and supporting materials are maintained in both Russian and English. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-L10N-001` | 145 | **Localized docs, messages, and reporting.** Provide Russian documentation/reporting alongside the English baseline. _Adaptation:_ Code, scripts, and `README.md` use English as the open-source baseline; requirements docs exist in both Russian and English. | `may` | `partial` | Code and README in EN; `docs/requirements.md` (RU) and `docs/requirements.en.md` (EN); no localized CLI toggle (`planned`) | Documentation is clear in both RU and EN; JSON/SARIF keys remain language-stable. |

### 4.16. AI/ML Features (`AI`, 3)

Automated assistance for finding triage and remediation examples. Mandatory guardrail for `mess.systems`: final closure always stays with a human, and private code analysis routes only through a local self-hosted model gateway protected against prompt injection. Source: [dso.jet.su](https://dso.jet.su/).

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-AI-001` | 146 | **AI-assisted finding triage.** Suggest likely false positives with rationale via an LLM skill. **Automatic closing is forbidden:** a human approves every final decision. _Adaptation:_ Runs through a self-hosted local model gateway (no private code sent to external clouds) with prompt-injection defenses. | `should` | `gap` | Not implemented (planned skill reading stable SARIF output) (`planned`) | Evaluate on a labeled open benchmark: track removed FP share and wrongly dismissed TP share (near zero); auto-close disabled. |
| `DSP-AI-002` | 147 | **AI-generated contextual fixes.** Propose patch snippets or PR comments for findings, always re-validated by scanner and tests. | `may` | `gap` | Not implemented (`planned`) | Proposed patch passes a rerun of the gate (original finding resolved, no new blockers) plus human review. |
| `DSP-AI-003` | 148 | **ML-based detection of hidden malicious logic.** Detect backdoors, unexpected network calls, and risky instructions (including auditing agent skills and MCP). | `may` | `gap` | No ML module or skills/MCP risky-instruction ruleset (`planned`) | Fixture set of safe and malicious skills/MCP scenarios with separate TPR and FPR metrics. |

---

## 5. Analysis Quality and KotlinMeter Plan (`QUAL`, 8)

Inspiration for separating detection and false-positive evaluation across positive and negative scenarios: [dso.jet.su](https://dso.jet.su/).

In the source methodology, non-functional quality evaluation comprises **8 language projects × 20 checks (160 checks)**: **128** positive detections expected and **32** negative controls (where any alert counts as a false positive). For `mess.systems`, this idea is carried forward as a clean-room open benchmark called **KotlinMeter** (planned as a separate open repository, without copying any SASTmeter code, archives, files, or test cases).

### 5.1. Quality Metrics (Measured Strictly Separately)

For every scanner, rule pack, and mode (single-file / inter-file / bytecode), two metrics are computed separately:

- **Detection Rate (TPR / Recall):** `TPR = TP / (TP + FN)` — fraction of vulnerable cases (`expect_finding: true`) detected.
- **False-Positive Rate (FPR):** `FPR = FP / (FP + TN)` — fraction of safe control cases (`expect_finding: false`: sanitizers, unreachable branches, safe equivalents, benign dummy values) triggering an alert.

**KotlinMeter reporting rules:**
1. `TPR` and `FPR` are always reported side by side with exact denominators (`TP/FN/FP/TN`). Combining them into a single blended score is prohibited so high detection never hides high noise.
2. Metrics are broken down by **CWE and check class**: command injection, SSRF, file handling and path traversal, secret leaks, TLS validation, logging leaks, SQL injection, deserialization, path sensitivity (dead branches), sanitizers/allowlists, inter-file and async propagation.
3. **KotlinMeter** is built clean-room from public CWE and OWASP references under Apache-2.0 or MIT in a separate open repository later.
4. **SASTmeter runs remain private.** Because no open license for SASTmeter archives is confirmed, their source code, cases, and detailed per-case result tables are never published or stored inside `mess-systems`.

### 5.2. Quality Evaluation Requirements

| ID | Src # | Requirement | Priority | Status | Component / Stage | Acceptance Check |
| --- | --- | --- | --- | --- | --- | --- |
| `DSP-QUAL-001` | — | **Separate detection rate (TPR) and false-positive rate (FPR).** Measure recall on vulnerable cases and false-positive rate on safe controls strictly separately — never collapse both into one blended score. | `must` | `gap` | Benchmark harness not built yet (`planned`) | Evaluator outputs `TPR = TP / (TP + FN)` and `FPR = FP / (FP + TN)` in separate columns and rejects single-score summaries. |
| `DSP-QUAL-002` | — | **Per-CWE and per-class metric breakdown.** Break TP, FN, FP, and TN down by CWE and technical class (command injection, SSRF, path traversal, secrets, TLS, logging, SQL, deserialization, path sensitivity, sanitizers, inter-file and async flows). | `must` | `gap` | Not implemented (`planned`) | Benchmark JSON/Markdown reports include exact denominators for each CWE/class. |
| `DSP-QUAL-003` | — | **Negative control cases (noise measurement).** Include safe control cases (unreachable branches, valid sanitizers/allowlists, safe wrappers, benign dummy strings) in every suite to measure FPR honestly. | `must` | `gap` | Not implemented (proportion reference: 32 negative controls out of 160 checks in the source methodology) (`planned`) | At least 20–25% of KotlinMeter cases are tagged `expect_finding: false` covering sanitizers, dead branches, and safe patterns. |
| `DSP-QUAL-004` | — | **Clean-room open KotlinMeter benchmark.** Independent public Kotlin benchmark (Ktor/Spring/Gradle/CLI), authored from scratch from public CWE and OWASP references under Apache-2.0/MIT — no SASTmeter code, files, archives, or test cases. Will live in a separate open repository later. | `must` | `gap` | Planned separate open repository (not created yet) (`planned`) | Each case carries its own expected-result manifest, CWE/OWASP reference, and clean open-source history. |
| `DSP-QUAL-005` | — | **Keep SASTmeter runs private.** Because SASTmeter archives carry no confirmed open license, any local runs against them stay strictly private: source code, cases, and detailed per-case tables are never committed or published in `mess-systems/devsecops-pipeline`. | `must` | `covered` | Policy stated in `NOTICE`, `README.md`, and this document (zero SASTmeter files in repo) (`stage1`) | Repository tree and git history contain zero SASTmeter archives, sources, or copied tables. |
| `DSP-QUAL-006` | — | **Reproducible testbed metadata.** Record benchmark commit, exact scanner and rule-pack versions/SHA-256 (`tools.lock.yaml`), CLI flags, OS, CPU/RAM, and analysis mode (single-file / inter-file / bytecode) with every run. | `must` | `partial` | `tools.lock.yaml` pins versions and SHA-256; no benchmark environment passport template yet (`planned`) | Benchmark report ships with an environment JSON passport; reruns reproduce matching TP/FN/FP/TN. |
| `DSP-QUAL-007` | — | **Measure LLM triage impact on TPR and FPR.** When an AI triage layer is added, evaluate the same benchmark before and after triage: how many false positives were removed and how many true positives were wrongly dismissed. | `should` | `gap` | Depends on DSP-AI-001 and DSP-QUAL-004 (`planned`) | Comparison report prints ΔFPR (noise reduction) and ΔTPR (missed-bug regression near zero). |
| `DSP-QUAL-008` | — | **Runtime and resource-usage tracking.** Measure per-scanner wall-time, peak RSS, and cache size on reference repos to ensure PR-gate viability. | `should` | `gap` | No automatic per-scanner timing in `gate-report.json` (`planned`) | Measurement report records wall-time and peak RSS per tool; budget regressions are flagged. |

---

## 6. Gap Summary (`gap`) and Priorities

### 6.1. Top 10 Highest-Priority Gaps

| # | Gap | Affected IDs | Why It Matters | Proposed Stage |
| ---: | --- | --- | --- | --- |
| 1 | **Kotlin coverage (SpotBugs + Find Security Bugs + own Apache-2.0 rules)** | `DSP-LANG-019`, `DSP-SAST-012` | Mandatory language in the `mess.systems` stack; `AikidoSec/opengrep-rules` ships 0 Kotlin rules and no bytecode analyzer exists yet | **stage3 (priority #1)** |
| 2 | **Distributable rules for Go, Python, TypeScript, JavaScript, Java, SQL** | `DSP-LANG-012`, `015`, `017`, `027`, `033`, `036` | `stage1` ships only 2 YAML workflow rules; application code is not scanned by SAST yet | **stage3** |
| 3 | **Taint analysis, inter-file analysis, and Opengrep v2.2.0 accuracy validation** | `DSP-SAST-006`, `DSP-SAST-011`, `DSP-SAST-005..009` | Inter-file mode is advertised but neither enabled nor measured against positive and negative controls | **stage3** |
| 4 | **Clean-room open KotlinMeter benchmark with separate TPR/FPR per CWE** | `DSP-QUAL-001..004`, `DSP-QUAL-006` | Without an independent clean-room benchmark, useful rules cannot be separated from noise | **stage3** |
| 5 | **SCA API reachability (correlating Trivy/OSV with code call graphs)** | `DSP-SCA-001` | Cuts noise from transitive dependencies that the application never calls | **stage3–stage4** |
| 6 | **Baseline and triage carryover (block only *new* findings)** | `DSP-RES-002`, `DSP-REP-002`, `DSP-SAST-001` | Enables low-friction adoption on existing repos without bulk re-triaging | **stage3–stage4** |
| 7 | **Reusable Stage 2 CI workflows, scheduled runs, and live Forgejo test** | `DSP-INT-003`, `DSP-SCAN-001`, `DSP-SCAN-002` | Stage 2 (`hadolint`, `shellcheck`, `zizmor`, `osv-scanner`) is currently script-only, with no `schedule` run or live Forgejo check | **stage2 → stage3** |
| 8 | **SBOM CycloneDX and artifact/rule signing (`minisign` / `cosign`)** | `DSP-REP-017`, `DSP-OPS-001` | Covers supply-chain visibility and integrity of distributed rule packs | **stage3–stage4** |
| 9 | **Aggregation, compliance reports (OWASP/CWE Top 25/GOST), and dashboards** | `DSP-ARCH-007`, `DSP-REP-004`, `007`, `008`, `019..021` | Optional server layer (e.g., DefectDojo behind external SSO proxy) for team-wide triage | **stage4** |
| 10 | **Local LLM triage and fix proposals (no auto-close)** | `DSP-AI-001..003`, `DSP-QUAL-007` | Added only after KotlinMeter measures baseline FPR, with prompt-injection defenses | **stage5 (AI layer)** |

### 6.2. Complete List of `gap` Requirements (69)

| ID | Priority | Requirement | Current State | Proposed Stage |
| --- | --- | --- | --- | --- |
| `DSP-LANG-019` | `must` | Kotlin support (mandatory) | Mandatory language. Opengrep parses Kotlin and `osv-scanner` checks `gradle.lockfile` (SCA), but there are 0 Kotlin SAST rules and no JVM bytecode analysis | stage3 (priority #1) |
| `DSP-QUAL-001` | `must` | Separate detection rate (TPR) and false-positive rate (FPR) | Benchmark harness not built yet | stage3 |
| `DSP-QUAL-002` | `must` | Per-CWE and per-class metric breakdown | Not implemented | stage3 |
| `DSP-QUAL-003` | `must` | Negative control cases (noise measurement) | Not implemented (proportion reference: 32 negative controls out of 160 checks in the source methodology) | stage3 |
| `DSP-QUAL-004` | `must` | Clean-room open KotlinMeter benchmark | Planned separate open repository (not created yet) | stage3 |
| `DSP-SAST-006` | `must` | Taint analysis with data-flow trace | Supported by Opengrep engine, unused by AikidoSec rules (0 app-code rules) and unverified | stage3 |
| `DSP-SAST-011` | `must` | Inter-file and inter-procedural analysis | Opengrep v2.2.0 inter-file mode is neither enabled nor measured; SpotBugs not yet connected | stage3 |
| `DSP-AI-001` | `should` | AI-assisted finding triage | Not implemented (planned skill reading stable SARIF output) | stage5 (AI layer) |
| `DSP-ARCH-004` | `should` | Containerized delivery | Not implemented (bash installers only) | stage4 |
| `DSP-ARCH-007` | `should` | Centralized web UI for project status and metrics | CI Markdown Summary only (no centralized UI) | stage4 |
| `DSP-LANG-012` | `should` | Go support | Opengrep CLI present, no Go rules; `osv-scanner` covers `go.sum` (SCA) | stage3–stage4 |
| `DSP-LANG-015` | `should` | Java support | Opengrep CLI present, no Java rules; bytecode not analyzed | stage3–stage4 |
| `DSP-LANG-017` | `should` | JavaScript support | Opengrep CLI present, no AikidoSec JS rules; lockfile SCA in Stage 2 | stage3–stage4 |
| `DSP-LANG-027` | `should` | Python support | Opengrep CLI present, no Python rules; `osv-scanner` covers `poetry.lock`/`uv.lock` (SCA) | stage3–stage4 |
| `DSP-LANG-033` | `should` | SQL support | No SAST rules for SQL files or dynamic queries | stage3–stage4 |
| `DSP-LANG-036` | `should` | TypeScript support | Opengrep CLI present, no AikidoSec TS rules; lockfile SCA (`bun.lock`/`package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`) in Stage 2 | stage3–stage4 |
| `DSP-QUAL-007` | `should` | Measure LLM triage impact on TPR and FPR | Depends on DSP-AI-001 and DSP-QUAL-004 | stage4 |
| `DSP-QUAL-008` | `should` | Runtime and resource-usage tracking | No automatic per-scanner timing in `gate-report.json` | stage4 |
| `DSP-REP-002` | `should` | Remediation progress and filtered reports | Each run emits a standalone snapshot without historical diffing | stage4 |
| `DSP-REP-004` | `should` | OWASP compliance rollup | No CWE → OWASP mapping in `sarif_gate.py` | stage4 |
| `DSP-REP-007` | `should` | CWE/SANS Top 25 rollup | Not generated yet (depends on CWE tags in rule packs) | stage4 |
| `DSP-REP-017` | `should` | SBOM CycloneDX format | Trivy supports CycloneDX, but `run-local.sh` and `run-stage2.sh` do not emit it yet; Syft not integrated | stage3–stage4 |
| `DSP-RES-003` | `should` | Bulk status updates | No bulk triage UI/CLI (optional findings registry layer) | stage4 |
| `DSP-SAST-001` | `should` | Incremental change analysis | `run-local.sh` and `run-stage2.sh` always scan the full directory | stage4 |
| `DSP-SAST-005` | `should` | Control-flow analysis (CFG) | Claimed in Opengrep engine, not verified with rules and tests on target languages | stage4 |
| `DSP-SAST-007` | `should` | Alias and variable reassignment tracking | Unverified on target-stack rules | stage4 |
| `DSP-SAST-008` | `should` | Constant propagation | Unverified on target-stack rules | stage4 |
| `DSP-SAST-009` | `should` | Type propagation and resolution | No typed analyzer integrated yet (SpotBugs/FindSecBugs deferred to Stage 3) | stage4 |
| `DSP-SAST-012` | `should` | Bytecode and packaged artifact analysis | Trivy `fs` inspects metadata/packages only; no JVM bytecode analyzer integrated | stage3 |
| `DSP-SCA-001` | `should` | Static reachability enrichment for SCA findings | Trivy and `osv-scanner v2.8.1` report lockfile CVEs without call-graph reachability | stage3–stage4 |
| `DSP-SCAN-002` | `should` | Scheduled scans | Caller workflow examples in README include only `pull_request` and `push` (no `schedule`) | stage3–stage4 |
| `DSP-AI-002` | `may` | AI-generated contextual fixes | Not implemented | stage5 (AI layer) |
| `DSP-AI-003` | `may` | ML-based detection of hidden malicious logic | No ML module or skills/MCP risky-instruction ruleset | stage5 (AI layer) |
| `DSP-AUD-007` | `may` | Forward events to external SIEM | No built-in connector; external collection of `gate-report.json` is possible | planned (optional) |
| `DSP-INT-004` | `may` | IDE and local developer tooling integration | No pre-commit config or IDE guide yet (Opengrep/SARIF Viewer usable manually) | planned (optional) |
| `DSP-INT-006` | `may` | Issue-tracker integration | No automated issue creation from blocking findings | planned (optional) |
| `DSP-LANG-005` | `may` | ASP.NET support | Opengrep CLI without C#/ASP.NET rules | planned (optional) |
| `DSP-LANG-006` | `may` | C support | Opengrep CLI without C rules | planned (optional) |
| `DSP-LANG-007` | `may` | C++ support | Opengrep CLI without C++ rules | planned (optional) |
| `DSP-LANG-008` | `may` | C# support | Opengrep CLI without C# rules | planned (optional) |
| `DSP-LANG-010` | `may` | Dart support | Opengrep CLI without Dart rules | planned (optional) |
| `DSP-LANG-013` | `may` | Groovy support | No Gradle/Groovy build script rules | planned (optional) |
| `DSP-LANG-014` | `may` | HTML5 support | Opengrep CLI without HTML5 rules | planned (optional) |
| `DSP-LANG-016` | `may` | Java for Android support | No mobile rules or manifest checks | planned (optional) |
| `DSP-LANG-018` | `may` | JSP support | No JSP rules | planned (optional) |
| `DSP-LANG-021` | `may` | Lua support | No Lua rules | planned (optional) |
| `DSP-LANG-022` | `may` | Objective-C support | No Objective-C rules | planned (optional) |
| `DSP-LANG-024` | `may` | Perl support | No Perl rules | planned (optional) |
| `DSP-LANG-025` | `may` | PHP support | Opengrep CLI present, no PHP rules | planned (optional) |
| `DSP-LANG-026` | `may` | PL/SQL support | No PL/SQL rules | planned (optional) |
| `DSP-LANG-029` | `may` | Ruby support | Opengrep CLI present, no Ruby rules | planned (optional) |
| `DSP-LANG-030` | `may` | Rust support | Opengrep CLI present, no Rust rules; `osv-scanner` covers `Cargo.lock` (SCA) | planned (optional) |
| `DSP-LANG-031` | `may` | Scala support | Opengrep CLI without Scala rules; no JVM bytecode analysis | planned (optional) |
| `DSP-LANG-032` | `may` | Solidity support | No smart-contract analysis | planned (optional) |
| `DSP-LANG-034` | `may` | Swift support | No Swift rules | planned (optional) |
| `DSP-LANG-035` | `may` | T-SQL support | No T-SQL rules | planned (optional) |
| `DSP-LANG-041` | `may` | Vyper support | No smart-contract analysis | planned (optional) |
| `DSP-PROJ-002` | `may` | Search and filter project list | Not available outside the Git forge UI | planned (optional) |
| `DSP-REP-003` | `may` | Report templates | `summary.md` layout is hardcoded in `scripts/sarif_gate.py` | planned (optional) |
| `DSP-REP-005` | `may` | PCI DSS compliance rollup | Not implemented | planned (optional) |
| `DSP-REP-006` | `may` | NIST compliance rollup | Not implemented | planned (optional) |
| `DSP-REP-008` | `may` | GOST compliance rollup | Not implemented (deferred until decision on full-text GOST review) | planned (optional) |
| `DSP-REP-009` | `may` | Custom compliance profile reports | No declarative compliance profile layer | planned (optional) |
| `DSP-REP-013` | `may` | XML format | Not implemented (SARIF and JSON prioritized) | planned (optional) |
| `DSP-REP-014` | `may` | PDF format | Not implemented (Markdown/SARIF suffice for repo workflow) | planned (optional) |
| `DSP-REP-015` | `may` | HTML format | Markdown (`summary.md`) exists; no static HTML generator | planned (optional) |
| `DSP-REP-016` | `may` | CSV format | Not implemented (trivially derivable from `gate-report.json`) | planned (optional) |
| `DSP-REP-020` | `may` | Customize built-in dashboards | No web console | planned (optional) |
| `DSP-REP-021` | `may` | Create custom dashboards | No time-series or metrics store | planned (optional) |

---

## 7. Relationship to the Blueprint and `apply-devsecops-baseline` Skill

This document is the single source of `DSP-*` identifiers for two downstream artifacts:

1. **Future DevSecOps blueprint (`mess.systems`).**
   - Its requirements section references `DSP-*` IDs instead of duplicating text, mapping maturity levels: base CI gate (`stage1`/`stage2`) → expanded stack with Kotlin, rules, SBOM, signing, and optional registry (`stage3`/`stage4`) → local AI triage layer (`stage5`).
   - It documents governance patterns for `N/A-by-design` items (protecting `.devsecops/policy.yaml` via branch protection and CODEOWNERS, external SSO proxy if DefectDojo is chosen).

2. **`apply-devsecops-baseline` skill.**
   - Uses `must` and key `should` requirements as an **acceptance checklist** when onboarding a repository:
     - verify `.devsecops/policy.yaml` and caller workflow (`DSP-PROJ-001`, `DSP-PROJ-003`, `DSP-INT-003`);
     - verify `permissions: contents: read` and secret scrubbing (`DSP-IAM-005`, `DSP-AUD-006`);
     - verify SARIF v2.1.0, `gate-report.json`, `summary.md`, and zero expired exceptions (`DSP-REP-011`, `DSP-REP-012`, `DSP-GATE-001`, `DSP-RES-001`);
     - detect repository stack (Kotlin/Go/Python/TS/IaC) and honestly report which `DSP-LANG-*` items are covered vs `gap`.
   - `N/A-by-design` and deferred `planned` items do not block baseline onboarding; they are reported explicitly as known limits.

---

## 8. Decisions Recorded and Open Questions

**Decided (2026-12-27):**
- Maintain both Russian ([requirements.md](requirements.md)) and English (this file) versions.
- Stage 3 Kotlin approach: **SpotBugs + Find Security Bugs + own Apache-2.0 rules**.
- **KotlinMeter** will be created later as a separate open repository (not part of this PR).
- This PR stacks on top of PR #1 (`feat/stage2-ts-iac`).

**Still open:**
1. Gate thresholds once baseline lands: keep `block_at: high` (`medium` for `betterleaks`) or switch to blocking on *new* findings only?
2. Optional server registry (DefectDojo) and whether to map `DSP-REP-008` against full texts of GOST R 71207-2024 and GOST R 56939-2024.
