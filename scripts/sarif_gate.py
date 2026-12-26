#!/usr/bin/env python3
"""Merge SARIF v2.1.0 reports and enforce a per-project DevSecOps policy gate.

Dependency-free Python 3 script.
Exit codes:
  0 - PASS (no blocking findings, no expired exceptions, valid policy & SARIF)
  1 - FAIL (blocking finding(s) and/or expired exception(s))
  2 - ERROR (usage error, invalid policy, malformed SARIF, or missing tool report)
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

SEVERITY_ORDER: dict[str, int] = {
    "unknown": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

REPO_LICENSE_FILENAMES = frozenset(
    {
        "license",
        "license.md",
        "license.txt",
        "copying",
        "copying.md",
        "copying.txt",
        "notice",
        "notice.md",
        "notice.txt",
    }
)


class PolicyError(ValueError):
    """Raised when a policy file cannot be parsed or violates schema rules."""


# ---------------------------------------------------------------------------
# Strict, dependency-free mini-YAML parser (supports JSON directly as well)
# ---------------------------------------------------------------------------

def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_scalar(raw: str, lineno: int) -> Any:
    val = raw.strip()
    if val == "":
        return None
    if val in ("true", "True"):
        return True
    if val in ("false", "False"):
        return False
    if val in ("null", "Null", "~"):
        return None
    if val == "[]":
        return []
    if val == "{}":
        return {}
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part, lineno) for part in _split_inline_list(inner, lineno)]
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        quote_ch = val[0]
        if len(val) < 2:
            raise PolicyError(f"Line {lineno}: unterminated quoted string")
        if quote_ch == '"':
            return json.loads(val)
        return val[1:-1].replace("''", "'")
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def _split_inline_list(text: str, lineno: int) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif ch == "," and not in_single and not in_double:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if in_single or in_double:
        raise PolicyError(f"Line {lineno}: unterminated quote in inline list")
    parts.append("".join(buf))
    return parts


def _split_key_value(text: str, lineno: int) -> tuple[str, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                key = text[:idx].strip()
                if not key:
                    raise PolicyError(f"Line {lineno}: empty mapping key")
                if (key.startswith('"') and key.endswith('"')) or (
                    key.startswith("'") and key.endswith("'")
                ):
                    key = str(_parse_scalar(key, lineno))
                return key, text[idx + 1 :].strip()
    raise PolicyError(f"Line {lineno}: expected 'key: value' mapping entry, got {text!r}")


def parse_policy_text(text: str, suffix: str = ".yaml") -> dict[str, Any]:
    stripped = text.lstrip()
    if suffix.lower() == ".json" or stripped.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"Invalid JSON policy: {exc}") from exc
        if not isinstance(data, dict):
            raise PolicyError("Policy root must be a mapping/object")
        return data

    tokens: list[tuple[int, int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise PolicyError(f"Line {lineno}: tabs are not allowed for indentation")
        cleaned = _strip_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((lineno, indent, cleaned.lstrip(" ")))

    if not tokens:
        raise PolicyError("Policy file is empty")

    pos = 0

    def parse_block(expected_indent: int) -> Any:
        nonlocal pos
        if pos >= len(tokens):
            return None
        lineno, indent, content = tokens[pos]
        if indent < expected_indent:
            return None
        if content == "-" or content.startswith("- "):
            return parse_seq(indent)
        return parse_map(indent)

    def parse_map(map_indent: int) -> dict[str, Any]:
        nonlocal pos
        result: dict[str, Any] = {}
        while pos < len(tokens):
            lineno, indent, content = tokens[pos]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise PolicyError(f"Line {lineno}: unexpected indentation {indent} (expected {map_indent})")
            if content == "-" or content.startswith("- "):
                raise PolicyError(f"Line {lineno}: unexpected sequence item inside mapping")
            key, rest = _split_key_value(content, lineno)
            if key in result:
                raise PolicyError(f"Line {lineno}: duplicate key {key!r}")
            pos += 1
            if rest == "":
                if pos < len(tokens) and tokens[pos][1] > map_indent:
                    result[key] = parse_block(tokens[pos][1])
                elif pos < len(tokens) and tokens[pos][1] == map_indent and (
                    tokens[pos][2] == "-" or tokens[pos][2].startswith("- ")
                ):
                    result[key] = parse_seq(map_indent)
                else:
                    result[key] = None
            else:
                result[key] = _parse_scalar(rest, lineno)
        return result

    def parse_seq(seq_indent: int) -> list[Any]:
        nonlocal pos
        items: list[Any] = []
        while pos < len(tokens):
            lineno, indent, content = tokens[pos]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise PolicyError(f"Line {lineno}: unexpected indentation {indent} (expected {seq_indent})")
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].strip() if len(content) > 1 else ""
            pos += 1
            if rest == "":
                if pos < len(tokens) and tokens[pos][1] > seq_indent:
                    items.append(parse_block(tokens[pos][1]))
                else:
                    items.append(None)
            elif _looks_like_mapping(rest):
                key, val_str = _split_key_value(rest, lineno)
                item_map: dict[str, Any] = {}
                if val_str == "":
                    if pos < len(tokens) and tokens[pos][1] > seq_indent + 2:
                        item_map[key] = parse_block(tokens[pos][1])
                    else:
                        item_map[key] = None
                else:
                    item_map[key] = _parse_scalar(val_str, lineno)
                if pos < len(tokens) and tokens[pos][1] > seq_indent:
                    sub_indent = tokens[pos][1]
                    extra = parse_map(sub_indent)
                    for ek, ev in extra.items():
                        if ek in item_map:
                            raise PolicyError(f"Line {lineno}: duplicate key {ek!r} in sequence item")
                        item_map[ek] = ev
                items.append(item_map)
            else:
                items.append(_parse_scalar(rest, lineno))
        return items

    def _looks_like_mapping(text: str) -> bool:
        if text.startswith("[") or text.startswith("{"):
            return False
        try:
            _split_key_value(text, 0)
            return True
        except PolicyError:
            return False

    parsed = parse_block(tokens[0][1])
    if pos != len(tokens):
        lineno, _, _ = tokens[pos]
        raise PolicyError(f"Line {lineno}: trailing unexpected content")
    if not isinstance(parsed, dict):
        raise PolicyError("Policy root must be a mapping")
    return parsed


# ---------------------------------------------------------------------------
# Policy validation
# ---------------------------------------------------------------------------

def _validate_severity(val: Any, ctx: str) -> str:
    if not isinstance(val, str):
        raise PolicyError(f"{ctx} must be a severity string, got {val!r}")
    norm = val.strip().lower()
    if norm not in SEVERITY_ORDER:
        allowed = ", ".join(SEVERITY_ORDER.keys())
        raise PolicyError(f"{ctx} has invalid severity {val!r} (allowed: {allowed})")
    return norm


def _parse_iso_date(val: Any, ctx: str) -> dt.date:
    if not isinstance(val, str) or not ISO_DATE_RE.match(val.strip()):
        raise PolicyError(f"{ctx} must be an ISO date YYYY-MM-DD, got {val!r}")
    try:
        return dt.date.fromisoformat(val.strip())
    except ValueError as exc:
        raise PolicyError(f"{ctx} is not a valid calendar date: {val!r}") from exc


def load_policy(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise PolicyError(f"Policy file not found: {path}")
    raw = parse_policy_text(path.read_text(encoding="utf-8"), suffix=path.suffix)

    allowed_top = {"version", "defaults", "tools", "exceptions"}
    unknown_top = set(raw.keys()) - allowed_top
    if unknown_top:
        raise PolicyError(f"Unknown top-level policy key(s): {sorted(unknown_top)}")

    if raw.get("version") != 1:
        raise PolicyError(f"Unsupported policy version: {raw.get('version')!r} (expected 1)")

    defaults_raw = raw.get("defaults") or {}
    if not isinstance(defaults_raw, dict):
        raise PolicyError("'defaults' must be a mapping")
    unknown_defaults = set(defaults_raw.keys()) - {"block_at", "warn_at"}
    if unknown_defaults:
        raise PolicyError(f"Unknown key(s) in 'defaults': {sorted(unknown_defaults)}")

    default_block = _validate_severity(defaults_raw.get("block_at", "high"), "defaults.block_at")
    default_warn = _validate_severity(defaults_raw.get("warn_at", "low"), "defaults.warn_at")

    tools_raw = raw.get("tools") or {}
    if not isinstance(tools_raw, dict):
        raise PolicyError("'tools' must be a mapping")
    tools: dict[str, dict[str, Any]] = {}
    for tool_name, cfg in tools_raw.items():
        if not isinstance(cfg, dict):
            raise PolicyError(f"tools.{tool_name} must be a mapping")
        norm_tool_name = tool_name.strip().lower()
        allowed_tkeys = {"enabled", "block_at", "warn_at"}
        if norm_tool_name == "trivy":
            allowed_tkeys.add("ignore_repo_license_files")
        unknown_tkeys = set(cfg.keys()) - allowed_tkeys
        if unknown_tkeys:
            raise PolicyError(f"Unknown key(s) in tools.{tool_name}: {sorted(unknown_tkeys)}")
        enabled = cfg.get("enabled", True)
        if not isinstance(enabled, bool):
            raise PolicyError(f"tools.{tool_name}.enabled must be boolean, got {enabled!r}")
        tool_entry: dict[str, Any] = {
            "enabled": enabled,
            "block_at": _validate_severity(cfg.get("block_at", default_block), f"tools.{tool_name}.block_at"),
            "warn_at": _validate_severity(cfg.get("warn_at", default_warn), f"tools.{tool_name}.warn_at"),
        }
        if norm_tool_name == "trivy":
            ignore_repo_lic = cfg.get("ignore_repo_license_files", False)
            if not isinstance(ignore_repo_lic, bool):
                raise PolicyError(
                    f"tools.{tool_name}.ignore_repo_license_files must be boolean, got {ignore_repo_lic!r}"
                )
            tool_entry["ignore_repo_license_files"] = ignore_repo_lic
        tools[norm_tool_name] = tool_entry

    exceptions_raw = raw.get("exceptions")
    if exceptions_raw is None:
        exceptions_raw = []
    if not isinstance(exceptions_raw, list):
        raise PolicyError("'exceptions' must be a list")

    exceptions: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    allowed_exc_keys = {"id", "tool", "rule_id", "path", "reason", "expires", "owner"}
    for idx, exc_item in enumerate(exceptions_raw, start=1):
        ctx = f"exceptions[{idx}]"
        if not isinstance(exc_item, dict):
            raise PolicyError(f"{ctx} must be a mapping")
        unknown_ekeys = set(exc_item.keys()) - allowed_exc_keys
        if unknown_ekeys:
            raise PolicyError(f"Unknown key(s) in {ctx}: {sorted(unknown_ekeys)}")

        for req in ("id", "tool", "rule_id", "reason", "expires"):
            if req not in exc_item or exc_item[req] is None or str(exc_item[req]).strip() == "":
                raise PolicyError(f"{ctx}.{req} is mandatory and must be non-empty")

        exc_id = str(exc_item["id"]).strip()
        if exc_id in seen_ids:
            raise PolicyError(f"Duplicate exception id: {exc_id!r}")
        seen_ids.add(exc_id)

        expires_date = _parse_iso_date(exc_item["expires"], f"{ctx}.expires")
        path_pat = exc_item.get("path")
        if path_pat is not None:
            path_pat = str(path_pat).strip() or None

        exceptions.append(
            {
                "id": exc_id,
                "tool": str(exc_item["tool"]).strip().lower(),
                "rule_id": str(exc_item["rule_id"]).strip(),
                "path": path_pat,
                "reason": str(exc_item["reason"]).strip(),
                "expires": expires_date,
                "owner": str(exc_item["owner"]).strip() if exc_item.get("owner") else None,
            }
        )

    return {
        "version": 1,
        "defaults": {"block_at": default_block, "warn_at": default_warn},
        "tools": tools,
        "exceptions": exceptions,
    }


# ---------------------------------------------------------------------------
# SARIF parsing, severity normalization & merging
# ---------------------------------------------------------------------------

def _severity_from_score(raw: Any) -> str | None:
    try:
        score = float(raw)
    except (TypeError, ValueError):
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "unknown"


def _normalize_finding_severity(result: dict[str, Any], rule: dict[str, Any]) -> str:
    r_props = result.get("properties") or {}
    rule_props = rule.get("properties") or {}

    for candidate in (r_props.get("severity"), rule_props.get("severity")):
        if isinstance(candidate, str) and candidate.strip().lower() in SEVERITY_ORDER:
            return candidate.strip().lower()

    # Trivy embeds severity label inside rule.properties.tags (e.g. ["license", "security", "LOW"]).
    tags = rule_props.get("tags") or []
    if isinstance(tags, list):
        for tag in tags:
            if isinstance(tag, str) and tag.strip().lower() in ("critical", "high", "medium", "low"):
                return tag.strip().lower()

    for score_val in (r_props.get("security-severity"), rule_props.get("security-severity")):
        mapped = _severity_from_score(score_val)
        if mapped is not None:
            return mapped

    level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
    level_str = str(level or "").strip().lower()
    if level_str == "error":
        return "high"
    if level_str == "warning":
        return "medium"
    if level_str == "note":
        return "low"
    return "unknown"


def _normalize_uri_path(raw_uri: str, base_dir: Path | None = None) -> str:
    uri = unquote(raw_uri or "").strip()
    if uri.startswith("file://"):
        uri = uri[len("file://"):]
    if base_dir is not None and uri.startswith("/"):
        try:
            uri = Path(uri).resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            pass
    uri = uri.replace("\\", "/")
    while uri.startswith("./"):
        uri = uri[2:]
    return uri


def _summarize_message(tool_name: str, raw_text: str) -> str:
    lines = [ln.strip() for ln in (raw_text or "").strip().splitlines() if ln.strip()]
    if not lines:
        return ""
    if tool_name == "trivy" and lines[0].startswith("Artifact:"):
        for prefix in ("Message:", "Title:", "License ", "Vulnerability "):
            for ln in lines[1:]:
                if ln.startswith(prefix):
                    return ln
    return lines[0]


def _extract_location(result: dict[str, Any], base_dir: Path | None = None) -> tuple[str, int]:
    locs = result.get("locations") or []
    uri = ""
    line = 1
    if locs and isinstance(locs[0], dict):
        phys = locs[0].get("physicalLocation") or {}
        art = phys.get("artifactLocation") or {}
        uri = unquote(str(art.get("uri") or ""))
        region = phys.get("region") or {}
        try:
            line = max(1, int(region.get("startLine") or 1))
        except (TypeError, ValueError):
            line = 1

    # Trivy reports loose license files under the synthetic URI "Loose File License(s)"
    # while recording the actual path in message.text as "Path: LICENSE".
    if uri == "Loose File License(s)":
        msg_text = str((result.get("message") or {}).get("text") or "")
        match = re.search(r"Path:\s*([^\r\n]+)", msg_text)
        if match:
            uri = match.group(1).strip()

    return _normalize_uri_path(uri, base_dir=base_dir), line


def _load_sarif_file(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"SARIF file not found: {path}")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid SARIF JSON in {path}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise ValueError(f"Invalid SARIF structure in {path}: missing 'runs' list")
    return doc


def _parse_sarif_arg(spec: str) -> tuple[str | None, Path]:
    if "=" in spec:
        tool_label, path_str = spec.split("=", 1)
        tool_label = tool_label.strip().lower()
        if not tool_label or not path_str.strip():
            raise ValueError(f"Invalid --sarif spec {spec!r}; expected TOOL=PATH or PATH")
        return tool_label, Path(path_str.strip())
    return None, Path(spec.strip())


def _is_trivy_license_finding(rule_id: str, rule_obj: dict[str, Any]) -> bool:
    if rule_id.startswith(":"):
        return True
    rule_name = str(rule_obj.get("name") or "").strip().lower()
    if rule_name == "license":
        return True
    tags = (rule_obj.get("properties") or {}).get("tags") or []
    if isinstance(tags, list):
        return any(str(t).strip().lower() == "license" for t in tags)
    return False


def _is_root_repo_license_file(path: str) -> bool:
    if not path or "/" in path or "\\" in path:
        return False
    return path.strip().lower() in REPO_LICENSE_FILENAMES


def _match_exception(
    finding: dict[str, Any],
    exceptions: list[dict[str, Any]],
) -> dict[str, Any] | None:
    for exc in exceptions:
        if exc["tool"] != finding["tool"]:
            continue
        if exc["rule_id"] != finding["rule_id"]:
            continue
        if exc["path"] is not None:
            if not fnmatch.fnmatch(finding["path"], exc["path"]):
                continue
        return exc
    return None


def evaluate_gate(
    sarif_specs: list[tuple[str | None, Path]],
    policy: dict[str, Any],
    today: dt.date,
    allow_missing_tools: bool = False,
    base_dir: Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any], int]:
    merged_runs: list[dict[str, Any]] = []
    seen_tools: set[str] = set()
    findings: list[dict[str, Any]] = []

    for tool_override, sarif_path in sarif_specs:
        doc = _load_sarif_file(sarif_path)
        for run in doc["runs"]:
            if not isinstance(run, dict):
                raise ValueError(f"Invalid SARIF run entry in {sarif_path}")
            merged_runs.append(run)
            driver = (run.get("tool") or {}).get("driver") or {}
            tool_name = tool_override or str(driver.get("name") or "unknown").strip().lower()
            seen_tools.add(tool_name)

            rules_list = driver.get("rules") or []
            rules_by_id: dict[str, dict[str, Any]] = {}
            for r in rules_list:
                if isinstance(r, dict) and r.get("id"):
                    rules_by_id[str(r["id"])] = r

            for res in run.get("results") or []:
                if not isinstance(res, dict):
                    continue
                rule_id = str(res.get("ruleId") or "unknown")
                rule_obj = rules_by_id.get(rule_id) or {}
                if not rule_obj and isinstance(res.get("ruleIndex"), int):
                    idx = res["ruleIndex"]
                    if 0 <= idx < len(rules_list) and isinstance(rules_list[idx], dict):
                        rule_obj = rules_list[idx]
                severity = _normalize_finding_severity(res, rule_obj)
                path_str, line_no = _extract_location(res, base_dir=base_dir)
                summary_msg = _summarize_message(tool_name, str((res.get("message") or {}).get("text") or ""))
                findings.append(
                    {
                        "tool": tool_name,
                        "rule_id": rule_id,
                        "severity": severity,
                        "path": path_str,
                        "line": line_no,
                        "message": summary_msg,
                        "is_license": _is_trivy_license_finding(rule_id, rule_obj)
                        if tool_name == "trivy"
                        else False,
                    }
                )

    enabled_tools = {
        name for name, cfg in policy["tools"].items() if cfg.get("enabled", True)
    }
    missing_tools = sorted(enabled_tools - seen_tools)
    if missing_tools and not allow_missing_tools:
        raise ValueError(
            f"Missing SARIF input for enabled tool(s): {', '.join(missing_tools)}"
        )

    expired_exceptions = [
        {
            "id": exc["id"],
            "tool": exc["tool"],
            "rule_id": exc["rule_id"],
            "expires": exc["expires"].isoformat(),
            "reason": exc["reason"],
        }
        for exc in policy["exceptions"]
        if exc["expires"] < today
    ]
    active_exceptions = [
        exc for exc in policy["exceptions"] if exc["expires"] >= today
    ]

    counts_by_tool: dict[str, dict[str, int]] = {}
    for tool_name in sorted(seen_tools):
        counts_by_tool[tool_name] = {k: 0 for k in SEVERITY_ORDER}

    blocked: list[dict[str, Any]] = []
    warned: list[dict[str, Any]] = []
    ignored_below_warn: list[dict[str, Any]] = []
    excepted: list[dict[str, Any]] = []
    suppressed_repo_licenses: list[dict[str, Any]] = []
    disabled_tool_findings = 0

    for f in findings:
        tool_name = f["tool"]
        sev = f["severity"]
        public_f = {k: v for k, v in f.items() if k != "is_license"}
        counts_by_tool.setdefault(tool_name, {k: 0 for k in SEVERITY_ORDER})
        counts_by_tool[tool_name][sev] += 1

        tool_cfg = policy["tools"].get(tool_name)
        if tool_cfg is not None and not tool_cfg.get("enabled", True):
            disabled_tool_findings += 1
            continue

        if (
            tool_name == "trivy"
            and tool_cfg is not None
            and tool_cfg.get("ignore_repo_license_files", False)
            and f.get("is_license", False)
            and _is_root_repo_license_file(f["path"])
        ):
            suppressed_repo_licenses.append(public_f)
            continue

        block_at = (tool_cfg or policy["defaults"])["block_at"]
        warn_at = (tool_cfg or policy["defaults"])["warn_at"]

        exc = _match_exception(public_f, active_exceptions)
        if exc is not None:
            entry = dict(public_f)
            entry["exception_id"] = exc["id"]
            entry["exception_expires"] = exc["expires"].isoformat()
            entry["exception_reason"] = exc["reason"]
            excepted.append(entry)
            continue

        sev_rank = SEVERITY_ORDER[sev]
        if sev_rank >= SEVERITY_ORDER[block_at]:
            blocked.append(public_f)
        elif sev_rank >= SEVERITY_ORDER[warn_at]:
            warned.append(public_f)
        else:
            ignored_below_warn.append(public_f)

    passed = len(blocked) == 0 and len(expired_exceptions) == 0
    verdict = "PASS" if passed else "FAIL"

    merged_sarif = {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA,
        "runs": merged_runs,
    }
    report = {
        "verdict": verdict,
        "today": today.isoformat(),
        "tools_seen": sorted(seen_tools),
        "missing_tools": missing_tools,
        "counts_by_tool_severity": counts_by_tool,
        "totals": {
            "findings": len(findings),
            "blocked": len(blocked),
            "warned": len(warned),
            "excepted": len(excepted),
            "suppressed_repo_licenses": len(suppressed_repo_licenses),
            "below_warn": len(ignored_below_warn),
            "disabled_tool_findings": disabled_tool_findings,
            "expired_exceptions": len(expired_exceptions),
        },
        "blocked": blocked,
        "warned": warned,
        "excepted": excepted,
        "suppressed_repo_licenses": suppressed_repo_licenses,
        "expired_exceptions": expired_exceptions,
    }
    return merged_sarif, report, 0 if passed else 1


def format_markdown_summary(report: dict[str, Any]) -> str:
    lines = [
        f"## DevSecOps Policy Gate: {report['verdict']}",
        "",
        f"Evaluation date (UTC): `{report['today']}`",
        "",
        "### Findings by tool and severity",
        "",
        "| Tool | Critical | High | Medium | Low | Unknown | Total |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    counts = report["counts_by_tool_severity"]
    if not counts:
        lines.append("| (none) | 0 | 0 | 0 | 0 | 0 | 0 |")
    else:
        for tool_name in sorted(counts):
            c = counts[tool_name]
            total = sum(c.values())
            lines.append(
                f"| {tool_name} | {c['critical']} | {c['high']} | {c['medium']} | "
                f"{c['low']} | {c['unknown']} | {total} |"
            )

    t = report["totals"]
    lines.extend(
        [
            "",
            f"- **Blocked:** {t['blocked']}",
            f"- **Warned:** {t['warned']}",
            f"- **Excepted (active):** {t['excepted']}",
            f"- **Repo license files ignored:** {t['suppressed_repo_licenses']}",
            f"- **Expired exceptions:** {t['expired_exceptions']}",
        ]
    )

    if report["expired_exceptions"]:
        lines.extend(["", "### Expired exceptions (FAIL)"])
        for exc in report["expired_exceptions"]:
            lines.append(
                f"- `{exc['id']}` ({exc['tool']} / `{exc['rule_id']}`), "
                f"expired `{exc['expires']}`: {exc['reason']}"
            )

    if report["blocked"]:
        lines.extend(["", "### Blocking findings"])
        for f in report["blocked"]:
            lines.append(
                f"- **[{f['severity'].upper()}]** {f['tool']} `{f['rule_id']}` "
                f"at `{f['path']}:{f['line']}` — {f['message']}"
            )

    if report["warned"]:
        lines.extend(["", "### Warnings"])
        for f in report["warned"]:
            lines.append(
                f"- **[{f['severity'].upper()}]** {f['tool']} `{f['rule_id']}` "
                f"at `{f['path']}:{f['line']}` — {f['message']}"
            )

    if report["excepted"]:
        lines.extend(["", "### Accepted exceptions (active)"])
        for f in report["excepted"]:
            lines.append(
                f"- `{f['exception_id']}` ({f['tool']} `{f['rule_id']}` "
                f"at `{f['path']}:{f['line']}`, expires `{f['exception_expires']}`): "
                f"{f['exception_reason']}"
            )

    return "\n".join(lines) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Merge SARIF v2.1.0 reports and enforce a DevSecOps policy gate."
    )
    parser.add_argument(
        "--policy",
        required=True,
        help="Path to policy file (.yaml/.yml or .json).",
    )
    parser.add_argument(
        "--sarif",
        action="append",
        required=True,
        help="SARIF input as TOOL=PATH or PATH (repeatable).",
    )
    parser.add_argument(
        "--merged-out",
        default=None,
        help="Optional output path for the merged SARIF v2.1.0 file.",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional output path for the gate evaluation JSON report.",
    )
    parser.add_argument(
        "--summary-out",
        default=None,
        help="Optional output path for the Markdown summary report.",
    )
    parser.add_argument(
        "--today",
        default=None,
        help="Override evaluation date (YYYY-MM-DD, UTC). Defaults to current UTC date.",
    )
    parser.add_argument(
        "--allow-missing-tools",
        action="store_true",
        help="Do not fail if a tool enabled in the policy has no --sarif input.",
    )
    parser.add_argument(
        "--base-dir",
        default=None,
        help="Optional repository root used to relativize absolute/file:// URIs in reports.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        policy = load_policy(Path(args.policy))
        sarif_specs = [_parse_sarif_arg(spec) for spec in args.sarif]
        if args.today:
            today = _parse_iso_date(args.today, "--today")
        else:
            today = dt.datetime.now(dt.timezone.utc).date()
        merged_sarif, report, exit_code = evaluate_gate(
            sarif_specs=sarif_specs,
            policy=policy,
            today=today,
            allow_missing_tools=args.allow_missing_tools,
            base_dir=Path(args.base_dir) if args.base_dir else None,
        )
    except (PolicyError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.merged_out:
        out_p = Path(args.merged_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(merged_sarif, indent=2) + "\n", encoding="utf-8")

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    summary_md = format_markdown_summary(report)
    if args.summary_out:
        out_p = Path(args.summary_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(summary_md, encoding="utf-8")

    print(summary_md, end="")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
