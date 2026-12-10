"""Candidates -> SARIF 2.1.0 (GitHub code scanning)."""

# Vendored from pipeline/plumbline_trust/public/sarif.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

from ..triage.triage import Candidate

LEVEL = {"critical": "error", "high": "error", "error": "error", "medium": "warning", "moderate": "warning",
         "warning": "warning", "low": "note", "info": "note", "note": "note"}
HELP = "https://github.com/plumblinesecurity/plumbline-trust#rules"   # placeholder until the public site exists


def _level(c: Candidate) -> str:
    sev = str(c.extra.get("severity") or "").lower()
    if c.source.startswith(("gitleaks", "trufflehog")):
        return "error"
    return LEVEL.get(sev, "warning")


def _rule_id(c: Candidate) -> str:
    if c.source in ("osv", "grype"):
        return f"dependency/{c.extra.get('advisory') or c.id}"
    if c.source in ("gitleaks", "trufflehog"):
        return f"secret/{c.extra.get('rule', 'generic')}"
    return c.source.replace(":", "/")


def to_sarif(cands: list[Candidate], *, tool_version: str) -> dict:
    rules, results = {}, []
    for c in cands:
        rid = _rule_id(c)
        if rid not in rules:
            props = {k: v for k, v in {"cwe": c.extra.get("cwe"), "class": c.extra.get("class")}.items() if v}
            rules[rid] = {"id": rid, "name": rid.split("/")[-1], "shortDescription": {"text": c.title[:200]},
                          "helpUri": HELP, "properties": props}
        msg = c.title
        if c.extra.get("reachability") == "present-only":
            msg += f" [present-only: {c.reason}]"
        if c.extra.get("fixed"):
            msg += f" (fixed in {', '.join(c.extra['fixed'][:3])})"
        loc = {"physicalLocation": {"artifactLocation": {"uri": c.file or "mcp-tools.json"},
                                    **({"region": {"startLine": int(c.line)}} if c.line else {})}}
        if c.tool:
            loc["logicalLocations"] = [{"name": c.tool, "kind": "function"}]
        results.append({"ruleId": rid, "level": _level(c), "message": {"text": msg[:1000]}, "locations": [loc],
                        "partialFingerprints": {"plumbline-trust/v1": c.id}})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "plumbline-trust", "version": tool_version, "informationUri": HELP,
                                      "rules": list(rules.values())}},
                  "results": results}],
    }
