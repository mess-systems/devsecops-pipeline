#!/usr/bin/env python3
"""Convert betterleaks v2 JSON output (schema_version "1") to SARIF v2.1.0.

Dependency-free Python 3 script.
Safety guarantees:
- Refuses to embed unredacted secret values in SARIF output.
- Preserves match.fingerprint (SHA-256) for triage and ignore-file matching.
- Converts absolute paths to repository-relative POSIX URIs when --base-dir is set.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)
TOOL_INFO_URI = "https://github.com/betterleaks/betterleaks"

SEVERITY_MAP: dict[str, tuple[str, str, str]] = {
    # normalized_severity -> (sarif_level, security_severity_score, display_severity)
    "critical": ("error", "9.5", "CRITICAL"),
    "high": ("error", "8.0", "HIGH"),
    "medium": ("warning", "5.5", "MEDIUM"),
    "low": ("note", "2.0", "LOW"),
    "unknown": ("warning", "5.0", "UNKNOWN"),
}

CONFIDENCE_TO_SEVERITY: dict[str, str] = {
    "high": "high",
    "medium": "medium",
    "low": "low",
}


def is_redacted(value: str) -> bool:
    if not value:
        return True
    if "REDACTED" in value:
        return True
    if set(value) <= {"*"}:
        return True
    return False


def normalize_severity(finding: dict[str, Any]) -> str:
    raw_sev = str(finding.get("severity") or "").strip().lower()
    if raw_sev in ("critical", "high", "medium", "low"):
        return raw_sev
    confidence = str(finding.get("confidence") or "").strip().lower()
    if confidence in CONFIDENCE_TO_SEVERITY:
        return CONFIDENCE_TO_SEVERITY[confidence]
    # Fail-safe: unrated secret findings default to high.
    return "high"


def to_relative_uri(raw_path: str, base_dir: Path | None) -> str:
    if not raw_path:
        return "unknown"
    candidate = raw_path.replace("\\", "/")
    if base_dir is not None:
        base_resolved = base_dir.resolve()
        try:
            rel = Path(raw_path).resolve().relative_to(base_resolved)
            candidate = rel.as_posix()
        except ValueError:
            # Handle already-relative paths or non-matching roots cleanly.
            if not os.path.isabs(raw_path):
                candidate = Path(raw_path).as_posix()
            else:
                candidate = os.path.basename(raw_path)
    return quote(candidate, safe="/-_.~")


def convert_report(report: dict[str, Any], base_dir: Path | None = None) -> dict[str, Any]:
    schema_version = str(report.get("schema_version") or "")
    if schema_version != "1":
        raise ValueError(
            f"Unsupported betterleaks JSON schema_version: {schema_version!r} (expected '1')"
        )

    scan = report.get("scan") or {}
    scan_state = str(scan.get("state") or "")
    if scan_state and scan_state != "complete":
        scan_error = scan.get("error") or "unknown error"
        raise ValueError(
            f"Refusing to convert incomplete betterleaks scan (state={scan_state!r}): {scan_error}"
        )

    tool_version = str(scan.get("betterleaks_version") or "unknown")
    findings = report.get("findings")
    if findings is None:
        raise ValueError("Missing 'findings' array in betterleaks JSON report")
    if not isinstance(findings, list):
        raise ValueError("'findings' must be a JSON array")

    rules_by_id: dict[str, dict[str, Any]] = {}
    rule_index_by_id: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Each finding entry must be a JSON object")

        rule_id = str(finding.get("rule_id") or "unknown-secret")
        description = str(finding.get("description") or f"Potential secret detected ({rule_id}).")
        norm_sev = normalize_severity(finding)
        sarif_level, sec_score, display_sev = SEVERITY_MAP[norm_sev]
        confidence = str(finding.get("confidence") or "unknown").lower()

        if rule_id not in rules_by_id:
            rule_index_by_id[rule_id] = len(rules_by_id)
            tags = ["security", "secret", display_sev]
            if isinstance(finding.get("tags"), list):
                for tag in finding["tags"]:
                    tag_str = str(tag)
                    if tag_str and tag_str not in tags:
                        tags.append(tag_str)
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": description},
                "defaultConfiguration": {"level": sarif_level},
                "properties": {
                    "severity": norm_sev,
                    "security-severity": sec_score,
                    "confidence": confidence,
                    "tags": tags,
                },
            }

        match = finding.get("match") or {}
        raw_value = str(match.get("value") or "")
        raw_full = str(match.get("full") or "")
        redacted_value = raw_value if is_redacted(raw_value) else "[REDACTED-BY-CONVERTER]"
        redacted_full = raw_full if is_redacted(raw_full) else "[REDACTED-BY-CONVERTER]"
        fingerprint = str(match.get("fingerprint") or "")
        entropy = match.get("entropy")

        location = finding.get("location") or {}
        rel_uri = to_relative_uri(str(location.get("path") or ""), base_dir)
        start_line = max(1, int(location.get("start_line") or 1))
        end_line = max(start_line, int(location.get("end_line") or start_line))
        start_col = max(1, int(location.get("start_column") or 1))
        end_col = max(start_col, int(location.get("end_column") or start_col))

        msg_parts = [f"Secret detected by rule '{rule_id}' (confidence: {confidence})."]
        if fingerprint:
            msg_parts.append(f"Fingerprint: {fingerprint}")
        msg_parts.append(f"Value: {redacted_value}")

        result_props: dict[str, Any] = {
            "severity": norm_sev,
            "confidence": confidence,
            "security-severity": sec_score,
        }
        if entropy is not None:
            result_props["entropy"] = entropy
        if isinstance(finding.get("attributes"), dict) and finding["attributes"]:
            result_props["attributes"] = finding["attributes"]
        if redacted_full and redacted_full != redacted_value:
            result_props["redacted_match"] = redacted_full

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_index_by_id[rule_id],
            "level": sarif_level,
            "message": {"text": " ".join(msg_parts)},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": rel_uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": start_line,
                            "startColumn": start_col,
                            "endLine": end_line,
                            "endColumn": end_col,
                        },
                    }
                }
            ],
            "properties": result_props,
        }
        if fingerprint:
            result["partialFingerprints"] = {"betterleaksValueSha256": fingerprint}

        results.append(result)

    return {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "betterleaks",
                        "fullName": "betterleaks secret scanner",
                        "version": tool_version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "results": results,
            }
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Convert betterleaks v2 JSON report to SARIF v2.1.0."
    )
    parser.add_argument("--input", "-i", required=True, help="Input betterleaks v2 JSON file.")
    parser.add_argument("--output", "-o", required=True, help="Output SARIF v2.1.0 JSON file.")
    parser.add_argument(
        "--base-dir",
        default=None,
        help="Repository root used to rewrite absolute paths to relative URIs.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    in_path = Path(args.input)
    out_path = Path(args.output)
    base_dir = Path(args.base_dir) if args.base_dir else None

    try:
        report = json.loads(in_path.read_text(encoding="utf-8"))
        sarif = convert_report(report, base_dir=base_dir)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
