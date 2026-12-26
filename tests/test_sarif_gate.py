from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import sarif_gate as gate  # noqa: E402


def _make_sarif(
    tool_name: str,
    results: list[dict],
    rules: list[dict] | None = None,
) -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": "1.0.0",
                        "rules": rules or [],
                    }
                },
                "results": results,
            }
        ],
    }


def _make_result(
    rule_id: str,
    uri: str,
    level: str = "warning",
    line: int = 1,
    message: str = "Finding message",
    properties: dict | None = None,
) -> dict:
    res = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        ],
    }
    if properties is not None:
        res["properties"] = properties
    return res


class PolicyParserTests(unittest.TestCase):
    def test_parses_yaml_with_comments_and_exceptions(self) -> None:
        yaml_text = """
# Comment line
version: 1
defaults:
  block_at: high # inline comment
  warn_at: low
tools:
  opengrep:
    enabled: true
    block_at: high
    warn_at: low
  trivy:
    enabled: true
exceptions:
  - id: EXC-001
    tool: trivy
    rule_id: ":CC-BY-4.0"
    path: "LICENSE"
    reason: "Approved docs license."
    expires: "2027-06-30"
    owner: "mess.systems"
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "policy.yaml"
            p.write_text(yaml_text, encoding="utf-8")
            pol = gate.load_policy(p)
        self.assertEqual(pol["defaults"]["block_at"], "high")
        self.assertEqual(len(pol["exceptions"]), 1)
        self.assertEqual(pol["exceptions"][0]["rule_id"], ":CC-BY-4.0")
        self.assertEqual(pol["exceptions"][0]["expires"], dt.date(2027, 6, 30))

    def test_rejects_missing_reason_or_expiry(self) -> None:
        bad_no_reason = """
version: 1
exceptions:
  - id: EXC-1
    tool: trivy
    rule_id: CVE-2026-0001
    expires: "2027-01-01"
"""
        bad_no_expiry = """
version: 1
exceptions:
  - id: EXC-2
    tool: trivy
    rule_id: CVE-2026-0001
    reason: "Temporary waiver"
"""
        for txt in (bad_no_reason, bad_no_expiry):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp) / "policy.yaml"
                p.write_text(txt, encoding="utf-8")
                with self.assertRaises(gate.PolicyError):
                    gate.load_policy(p)

    def test_rejects_invalid_date_and_unknown_keys(self) -> None:
        bad_date = """
version: 1
exceptions:
  - id: EXC-1
    tool: opengrep
    rule_id: rule-a
    reason: "Wait for fix"
    expires: "2027-02-30"
"""
        bad_key = """
version: 1
unexpected: true
"""
        for txt in (bad_date, bad_key):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp) / "policy.yaml"
                p.write_text(txt, encoding="utf-8")
                with self.assertRaises(gate.PolicyError):
                    gate.load_policy(p)


class GateEvaluationTests(unittest.TestCase):
    def _write_files(
        self,
        tmp: str,
        policy_text: str,
        sarifs: dict[str, dict],
    ) -> tuple[Path, list[tuple[str | None, Path]]]:
        pol_path = Path(tmp) / "policy.yaml"
        pol_path.write_text(policy_text, encoding="utf-8")
        specs: list[tuple[str | None, Path]] = []
        for tool, data in sarifs.items():
            sp = Path(tmp) / f"{tool}.sarif"
            sp.write_text(json.dumps(data), encoding="utf-8")
            specs.append((tool, sp))
        return pol_path, specs

    def test_pass_with_warnings_only(self) -> None:
        policy_text = """
version: 1
defaults:
  block_at: high
  warn_at: low
tools:
  opengrep:
    enabled: true
  trivy:
    enabled: true
exceptions: []
"""
        trivy_rule = {
            "id": ":CC-BY-4.0",
            "properties": {"tags": ["license", "security", "LOW"], "security-severity": "2.0"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            pol_path, specs = self._write_files(
                tmp,
                policy_text,
                {
                    "opengrep": _make_sarif(
                        "Opengrep",
                        [_make_result("wf-warn", ".github/workflows/a.yml", level="warning")],
                    ),
                    "trivy": _make_sarif(
                        "Trivy",
                        [
                            _make_result(
                                ":CC-BY-4.0",
                                "Loose%20File%20License%28s%29",
                                level="note",
                                message="Artifact: Loose File License(s)\nLicense CC-BY-4.0\n Path: LICENSE",
                            )
                        ],
                        rules=[trivy_rule],
                    ),
                },
            )
            pol = gate.load_policy(pol_path)
            merged, report, rc = gate.evaluate_gate(specs, pol, today=dt.date(2026, 12, 27))
        self.assertEqual(rc, 0)
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["totals"]["warned"], 2)
        self.assertEqual(report["totals"]["blocked"], 0)
        self.assertEqual(len(merged["runs"]), 2)
        # Trivy loose license path extraction
        trivy_warn = [w for w in report["warned"] if w["tool"] == "trivy"][0]
        self.assertEqual(trivy_warn["path"], "LICENSE")

    def test_blocks_high_finding_and_per_tool_override(self) -> None:
        policy_text = """
version: 1
defaults:
  block_at: high
  warn_at: low
tools:
  betterleaks:
    enabled: true
    block_at: medium
    warn_at: low
"""
        with tempfile.TemporaryDirectory() as tmp:
            pol_path, specs = self._write_files(
                tmp,
                policy_text,
                {
                    "betterleaks": _make_sarif(
                        "betterleaks",
                        [
                            _make_result(
                                "generic-api-key",
                                "config.env",
                                level="warning",
                                properties={"severity": "medium"},
                            )
                        ],
                    )
                },
            )
            pol = gate.load_policy(pol_path)
            _, report, rc = gate.evaluate_gate(specs, pol, today=dt.date(2026, 12, 27))
        self.assertEqual(rc, 1)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(report["totals"]["blocked"], 1)

    def test_active_exception_suppresses_matching_finding(self) -> None:
        policy_text = """
version: 1
tools:
  trivy:
    enabled: true
    block_at: high
    warn_at: low
exceptions:
  - id: EXC-100
    tool: trivy
    rule_id: CVE-2026-9999
    path: "deps/*.lock"
    reason: "Not reachable in CLI-only mode; upstream fix queued."
    expires: "2027-03-01"
"""
        with tempfile.TemporaryDirectory() as tmp:
            pol_path, specs = self._write_files(
                tmp,
                policy_text,
                {
                    "trivy": _make_sarif(
                        "Trivy",
                        [
                            _make_result(
                                "CVE-2026-9999",
                                "deps/app.lock",
                                level="error",
                                properties={"severity": "high"},
                            )
                        ],
                    )
                },
            )
            pol = gate.load_policy(pol_path)
            _, report, rc = gate.evaluate_gate(specs, pol, today=dt.date(2026, 12, 27))
        self.assertEqual(rc, 0)
        self.assertEqual(report["totals"]["blocked"], 0)
        self.assertEqual(report["totals"]["excepted"], 1)

    def test_expired_exception_fails_even_without_matching_finding(self) -> None:
        policy_text = """
version: 1
tools:
  opengrep:
    enabled: true
exceptions:
  - id: EXC-OLD
    tool: opengrep
    rule_id: old-rule
    reason: "Stale exception."
    expires: "2026-12-26"
"""
        with tempfile.TemporaryDirectory() as tmp:
            pol_path, specs = self._write_files(
                tmp,
                policy_text,
                {"opengrep": _make_sarif("Opengrep", [])},
            )
            pol = gate.load_policy(pol_path)
            _, report, rc = gate.evaluate_gate(specs, pol, today=dt.date(2026, 12, 27))
        self.assertEqual(rc, 1)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(report["totals"]["expired_exceptions"], 1)

    def test_missing_enabled_tool_errors_exit_2(self) -> None:
        policy_text = """
version: 1
tools:
  opengrep:
    enabled: true
  trivy:
    enabled: true
"""
        with tempfile.TemporaryDirectory() as tmp:
            pol_path, specs = self._write_files(
                tmp,
                policy_text,
                {"opengrep": _make_sarif("Opengrep", [])},
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS / "sarif_gate.py"),
                    "--policy",
                    str(pol_path),
                    "--sarif",
                    f"opengrep={specs[0][1]}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("trivy", proc.stderr)

    def test_ignores_root_repo_license_files_only(self) -> None:
        policy_text = """
version: 1
defaults:
  block_at: high
  warn_at: low
tools:
  trivy:
    enabled: true
    block_at: high
    warn_at: low
    ignore_repo_license_files: true
"""
        trivy_rule = {
            "id": ":CC-BY-4.0",
            "name": "License",
            "properties": {"tags": ["license", "security", "LOW"], "security-severity": "2.0"},
        }
        non_lic_rule = {
            "id": "DS001",
            "name": "Misconfiguration",
            "properties": {"tags": ["misconfiguration", "LOW"], "security-severity": "2.0"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            pol_path, specs = self._write_files(
                tmp,
                policy_text,
                {
                    "trivy": _make_sarif(
                        "Trivy",
                        [
                            _make_result(
                                ":CC-BY-4.0",
                                "Loose%20File%20License%28s%29",
                                level="note",
                                message="Artifact: Loose File License(s)\nLicense CC-BY-4.0\n Path: LICENSE",
                            ),
                            _make_result(
                                ":CC-BY-4.0",
                                "COPYING.txt",
                                level="note",
                                message="License CC-BY-4.0",
                            ),
                            _make_result(
                                ":CC-BY-4.0",
                                "vendor/LICENSE",
                                level="note",
                                message="License CC-BY-4.0",
                            ),
                            _make_result(
                                "DS001",
                                "LICENSE",
                                level="note",
                                message="Non-license finding",
                            ),
                        ],
                        rules=[trivy_rule, non_lic_rule],
                    )
                },
            )
            pol = gate.load_policy(pol_path)
            _, report, rc = gate.evaluate_gate(specs, pol, today=dt.date(2026, 12, 27))
        self.assertEqual(rc, 0)
        self.assertEqual(report["totals"]["suppressed_repo_licenses"], 2)
        self.assertEqual(report["totals"]["warned"], 2)
        warned_pairs = {(w["rule_id"], w["path"]) for w in report["warned"]}
        self.assertEqual(warned_pairs, {(":CC-BY-4.0", "vendor/LICENSE"), ("DS001", "LICENSE")})

    def test_root_license_warns_when_flag_disabled(self) -> None:
        policy_text = """
version: 1
tools:
  trivy:
    enabled: true
    ignore_repo_license_files: false
"""
        trivy_rule = {
            "id": ":Apache-2.0",
            "name": "License",
            "properties": {"tags": ["license", "LOW"]},
        }
        with tempfile.TemporaryDirectory() as tmp:
            pol_path, specs = self._write_files(
                tmp,
                policy_text,
                {
                    "trivy": _make_sarif(
                        "Trivy",
                        [_make_result(":Apache-2.0", "LICENSE", level="note")],
                        rules=[trivy_rule],
                    )
                },
            )
            pol = gate.load_policy(pol_path)
            _, report, rc = gate.evaluate_gate(specs, pol, today=dt.date(2026, 12, 27))
        self.assertEqual(rc, 0)
        self.assertEqual(report["totals"]["suppressed_repo_licenses"], 0)
        self.assertEqual(report["totals"]["warned"], 1)

    def test_rejects_ignore_repo_license_files_on_non_trivy_tool(self) -> None:
        policy_text = """
version: 1
tools:
  opengrep:
    enabled: true
    ignore_repo_license_files: true
"""
        with tempfile.TemporaryDirectory() as tmp:
            pol_path = Path(tmp) / "policy.yaml"
            pol_path.write_text(policy_text, encoding="utf-8")
            with self.assertRaises(gate.PolicyError):
                gate.load_policy(pol_path)



class Stage2GateTests(unittest.TestCase):
    def _write_files(self, tmp: str, policy_text: str, reports: dict[str, dict]) -> tuple[Path, list]:
        pol_path = Path(tmp) / "policy.yaml"
        pol_path.write_text(policy_text, encoding="utf-8")
        specs = []
        for tool_name, doc in reports.items():
            p = Path(tmp) / f"{tool_name}.sarif"
            p.write_text(json.dumps(doc), encoding="utf-8")
            specs.append((tool_name, p))
        return pol_path, specs

    def test_base_dir_relativizes_file_uri_and_matches_exception(self) -> None:
        policy_text = """
version: 1
tools:
  osv-scanner:
    enabled: true
    block_at: high
    warn_at: low
  shellcheck:
    enabled: true
    block_at: high
    warn_at: low
exceptions:
  - id: EXC-SC
    tool: shellcheck
    rule_id: SC2034
    path: "scripts/check-forbidden.sh"
    reason: "Nameref usage via local -n."
    expires: "2027-06-30"
"""
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            pol_path, specs = self._write_files(
                tmp,
                policy_text,
                {
                    "osv-scanner": _make_sarif(
                        "osv-scanner",
                        [
                            _make_result(
                                "CVE-2023-54404",
                                f"file://{repo_dir.resolve()}/bun.lock",
                                level="warning",
                                message="Package 'zod@3.25.76' is vulnerable.",
                            )
                        ],
                        rules=[
                            {
                                "id": "CVE-2023-54404",
                                "properties": {"security-severity": "8.2"},
                            }
                        ],
                    ),
                    "shellcheck": _make_sarif(
                        "shellcheck",
                        [
                            _make_result(
                                "SC2034",
                                f"{repo_dir.resolve()}/scripts/check-forbidden.sh",
                                level="warning",
                                line=103,
                                message="unused var",
                            )
                        ],
                    ),
                },
            )
            pol = gate.load_policy(pol_path)
            _, report, rc = gate.evaluate_gate(
                specs,
                pol,
                today=dt.date(2026, 12, 27),
                base_dir=repo_dir,
            )
        self.assertEqual(rc, 1)
        self.assertEqual(len(report["blocked"]), 1)
        self.assertEqual(report["blocked"][0]["path"], "bun.lock")
        self.assertEqual(report["blocked"][0]["severity"], "high")
        self.assertEqual(len(report["excepted"]), 1)
        self.assertEqual(report["excepted"][0]["path"], "scripts/check-forbidden.sh")

    def test_trivy_multiline_message_prefers_detail_line(self) -> None:
        policy_text = """
version: 1
tools:
  trivy:
    enabled: true
    block_at: high
    warn_at: low
"""
        with tempfile.TemporaryDirectory() as tmp:
            pol_path, specs = self._write_files(
                tmp,
                policy_text,
                {
                    "trivy": _make_sarif(
                        "Trivy",
                        [
                            _make_result(
                                "DS-0026",
                                "Dockerfile",
                                level="note",
                                message=(
                                    "Artifact: Dockerfile\n"
                                    "Type: dockerfile\n"
                                    "Severity: LOW\n"
                                    "Message: Add HEALTHCHECK instruction in your Dockerfile"
                                ),
                            )
                        ],
                    )
                },
            )
            pol = gate.load_policy(pol_path)
            _, report, rc = gate.evaluate_gate(specs, pol, today=dt.date(2026, 12, 27))
        self.assertEqual(rc, 0)
        self.assertEqual(
            report["warned"][0]["message"],
            "Message: Add HEALTHCHECK instruction in your Dockerfile",
        )

if __name__ == "__main__":
    unittest.main()
