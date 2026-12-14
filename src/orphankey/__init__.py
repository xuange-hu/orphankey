"""orphankey - orphan key and stale revocation detector.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("OK001", 'revoked key still referenced', "critical", 'a revoked key is still used by at least one service'),
    Rule("OK002", 'active key has no owner', "high", 'an active key has no accountable owner'),
    Rule("OK003", 'stale unreferenced active key', "high", 'an active key has no references and has not been used recently'),
    Rule("OK004", 'recent use after revocation', "high", 'a revoked key was used within seven days of the reference date'),
)
RULE_BY_ID = {r.id: r for r in RULES}


def _day(value):
    from datetime import date
    try:
        return date.fromisoformat(str(value).strip()[:10])
    except (ValueError, TypeError):
        return None


def audit_text(text: str, source: str = "keys.json") -> Report:
    findings = []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    keys = data.get("keys", [])
    refs = data.get("refs", [])
    if not isinstance(keys, list) or not isinstance(refs, list):
        report = build_report([])
        report.errors.append("keys and refs must be JSON arrays")
        return report
    as_of = _day(data.get("as_of", "2026-01-01")) or _day("2026-01-01")
    referenced = {}
    for ref in refs:
        if isinstance(ref, dict):
            kid = str(ref.get("key_id", ""))
            referenced.setdefault(kid, []).append(str(ref.get("service", "")))
    scanned = 0
    for idx, key in enumerate(keys, 1):
        if not isinstance(key, dict):
            continue
        scanned += 1
        kid = str(key.get("id", ""))
        status = str(key.get("status", "")).lower()
        owners = key.get("owners", [])
        used = _day(key.get("last_used"))
        using = referenced.get(kid, [])
        if status == "revoked" and using:
            findings.append(make(RULE_BY_ID, source, idx, "OK001",
                                 f"key={kid} status=revoked refs={using}"))
        if status == "active" and (not owners or not isinstance(owners, list)):
            findings.append(make(RULE_BY_ID, source, idx, "OK002", f"key={kid} owners={owners}"))
        if status == "active" and not using and used:
            days = (as_of - used).days
            if days > 90:
                findings.append(make(RULE_BY_ID, source, idx, "OK003",
                                     f"key={kid} last_used={used.isoformat()} idle={days}d"))
        if status == "revoked" and used:
            days = (as_of - used).days
            if 0 <= days <= 7:
                findings.append(make(RULE_BY_ID, source, idx, "OK004",
                                     f"key={kid} revoked but used {days}d ago"))
    return build_report(findings, scanned=scanned)


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
