#!/usr/bin/env python3
"""Convert ShellCheck JSON1 output to SARIF v2.1.0.

Dependency-free Python 3 script.
ShellCheck exit code 1 indicates lint findings; run ShellCheck with
'--format=json1' and allow exit codes 0 or 1 before passing output here.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

LEVEL_MAP: dict[str, tuple[str, str]] = {
    "error": ("error", "high"),
    "warning": ("warning", "medium"),
    "info": ("note", "low"),
    "style": ("note", "low"),
}


def _relativize_path(raw_path: str, base_dir: Path | None) -> str:
    if not raw_path:
        return "unknown"
    p = raw_path
    if base_dir is not None:
        try:
            rel = Path(p).resolve().relative_to(base_dir.resolve())
            return rel.as_posix()
        except ValueError:
            pass
    norm = p.replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    return norm


def convert_report(
    doc: dict[str, Any],
    base_dir: Path | None = None,
    tool_version: str = "0.12.0",
) -> dict[str, Any]:
    if not isinstance(doc, dict) or not isinstance(doc.get("comments"), list):
        raise ValueError("Invalid ShellCheck json1 payload: expected object with 'comments' list")

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for item in doc["comments"]:
        if not isinstance(item, dict):
            continue
        code = item.get("code")
        rule_id = f"SC{code}" if code is not None else "SC0000"
        raw_level = str(item.get("level") or "warning").strip().lower()
        sarif_level, norm_sev = LEVEL_MAP.get(raw_level, ("warning", "medium"))
        message = str(item.get("message") or "").strip() or f"ShellCheck finding {rule_id}"
        uri = _relativize_path(str(item.get("file") or ""), base_dir)
        start_line = max(1, int(item.get("line") or 1))
        end_line = max(start_line, int(item.get("endLine") or start_line))
        start_col = max(1, int(item.get("column") or 1))
        end_col = max(start_col, int(item.get("endColumn") or start_col))

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"ShellCheck {rule_id}"},
                "helpUri": f"https://www.shellcheck.net/wiki/{rule_id}",
                "defaultConfiguration": {"level": sarif_level},
                "properties": {
                    "tags": ["shell", "shellcheck"],
                    "severity": norm_sev,
                },
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": sarif_level,
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": start_line,
                                "startColumn": start_col,
                                "endLine": end_line,
                                "endColumn": end_col,
                            },
                        }
                    }
                ],
                "properties": {"severity": norm_sev},
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "shellcheck",
                        "version": tool_version,
                        "informationUri": "https://www.shellcheck.net/",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-i", "--input", required=True, help="ShellCheck json1 report path")
    parser.add_argument("-o", "--output", required=True, help="Output SARIF v2.1.0 path")
    parser.add_argument("--base-dir", default="", help="Base directory for relative URIs")
    parser.add_argument("--version", default="0.12.0", help="ShellCheck version string")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        base = Path(args.base_dir) if args.base_dir else None
        sarif = convert_report(raw, base_dir=base, tool_version=args.version)
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
