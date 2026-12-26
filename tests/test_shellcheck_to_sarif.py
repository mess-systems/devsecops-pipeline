from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import shellcheck_to_sarif as conv  # noqa: E402


class ShellcheckToSarifTests(unittest.TestCase):
    def test_empty_comments_produces_valid_sarif(self) -> None:
        sarif = conv.convert_report({"comments": []}, tool_version="0.12.0")
        self.assertEqual(sarif["version"], "2.1.0")
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "shellcheck")
        self.assertEqual(driver["version"], "0.12.0")
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_maps_severity_and_relativizes_paths(self) -> None:
        doc = {
            "comments": [
                {
                    "file": "/tmp/repo/deploy/smoke.sh",
                    "line": 31,
                    "endLine": 31,
                    "column": 10,
                    "endColumn": 25,
                    "level": "warning",
                    "code": 2337,
                    "message": "In pipefail mode, grep -q is subject to a race.",
                },
                {
                    "file": "/tmp/repo/bin/bad.sh",
                    "line": 5,
                    "endLine": 5,
                    "column": 1,
                    "endColumn": 4,
                    "level": "error",
                    "code": 1073,
                    "message": "Syntax error.",
                },
                {
                    "file": "/tmp/repo/bin/style.sh",
                    "line": 2,
                    "endLine": 2,
                    "column": 1,
                    "endColumn": 2,
                    "level": "info",
                    "code": 2086,
                    "message": "Double quote to prevent globbing.",
                },
            ]
        }
        sarif = conv.convert_report(doc, base_dir=Path("/tmp/repo"))
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 3)

        self.assertEqual(results[0]["ruleId"], "SC2337")
        self.assertEqual(results[0]["level"], "warning")
        self.assertEqual(results[0]["properties"]["severity"], "medium")
        self.assertEqual(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "deploy/smoke.sh",
        )

        self.assertEqual(results[1]["ruleId"], "SC1073")
        self.assertEqual(results[1]["level"], "error")
        self.assertEqual(results[1]["properties"]["severity"], "high")

        self.assertEqual(results[2]["ruleId"], "SC2086")
        self.assertEqual(results[2]["level"], "note")
        self.assertEqual(results[2]["properties"]["severity"], "low")

        rule_ids = [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]]
        self.assertEqual(rule_ids, ["SC1073", "SC2086", "SC2337"])

    def test_rejects_invalid_payload(self) -> None:
        with self.assertRaises(ValueError):
            conv.convert_report({"wrong": []})

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            in_file = Path(tmp) / "sc.json"
            out_file = Path(tmp) / "sc.sarif"
            in_file.write_text(json.dumps({"comments": []}), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS / "shellcheck_to_sarif.py"),
                    "-i",
                    str(in_file),
                    "-o",
                    str(out_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(loaded["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
