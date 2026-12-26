from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import betterleaks_to_sarif as conv  # noqa: E402


class BetterleaksToSarifTests(unittest.TestCase):
    def _sample_report(self, findings: list[dict], state: str = "complete") -> dict:
        return {
            "schema_version": "1",
            "findings": findings,
            "scan": {
                "state": state,
                "betterleaks_version": "2.0.3",
                "num_findings": len(findings),
            },
        }

    def test_empty_report_produces_valid_sarif(self) -> None:
        sarif = conv.convert_report(self._sample_report([]))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "betterleaks")
        self.assertEqual(driver["version"], "2.0.3")
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_finding_conversion_redacts_and_relativizes_path(self) -> None:
        report = self._sample_report(
            [
                {
                    "rule_id": "github-pat",
                    "description": "GitHub token detected.",
                    "confidence": "high",
                    "match": {
                        "full": "REDACTED",
                        "value": "REDACTED",
                        "entropy": 4.97,
                        "fingerprint": "a" * 64,
                    },
                    "attributes": {"resource": "fs.content"},
                    "location": {
                        "path": "/tmp/example-repo/sub/app.env",
                        "start_line": 3,
                        "end_line": 3,
                        "start_column": 10,
                        "end_column": 49,
                    },
                }
            ]
        )
        sarif = conv.convert_report(report, base_dir=Path("/tmp/example-repo"))
        res = sarif["runs"][0]["results"][0]
        self.assertEqual(res["ruleId"], "github-pat")
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["properties"]["severity"], "high")
        self.assertEqual(res["partialFingerprints"]["betterleaksValueSha256"], "a" * 64)
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "sub/app.env")

    def test_unredacted_value_is_scrubbed_by_converter(self) -> None:
        raw_secret = "synthetic-unredacted-value-do-not-emit"
        report = self._sample_report(
            [
                {
                    "rule_id": "generic-secret",
                    "confidence": "medium",
                    "match": {
                        "full": raw_secret,
                        "value": raw_secret,
                        "fingerprint": "b" * 64,
                    },
                    "location": {"path": "cfg.yaml", "start_line": 1},
                }
            ]
        )
        sarif = conv.convert_report(report)
        serialized = json.dumps(sarif)
        self.assertNotIn(raw_secret, serialized)
        self.assertIn("[REDACTED-BY-CONVERTER]", serialized)
        self.assertEqual(sarif["runs"][0]["results"][0]["properties"]["severity"], "medium")

    def test_rejects_wrong_schema_version_and_incomplete_scan(self) -> None:
        with self.assertRaises(ValueError):
            conv.convert_report({"schema_version": "2", "findings": [], "scan": {"state": "complete"}})
        with self.assertRaises(ValueError):
            conv.convert_report(self._sample_report([], state="incomplete"))

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            in_file = Path(tmp) / "bl.json"
            out_file = Path(tmp) / "bl.sarif"
            in_file.write_text(json.dumps(self._sample_report([])), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "betterleaks_to_sarif.py"), "-i", str(in_file), "-o", str(out_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(loaded["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
