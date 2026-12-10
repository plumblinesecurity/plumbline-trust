"""Pure parsers: scanner JSON -> triage Candidates. No I/O, no subprocesses."""

# Vendored from pipeline/plumbline_trust/scanners/parsers.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

import json

from ..triage.triage import Candidate
from .base import cand_id, redact, rel


# ---- dependency vulnerabilities ------------------------------------------------

def parse_osv(raw: str | dict, root: str | None = None) -> list[Candidate]:
    """osv-scanner v2 `scan source --format json`."""
    d = json.loads(raw) if isinstance(raw, str) else raw
    out = []
    for res in d.get("results") or []:
        lockfile = rel((res.get("source") or {}).get("path", ""), root)
        for pkg in res.get("packages") or []:
            p = pkg.get("package") or {}
            sev_by_id = {}
            for g in pkg.get("groups") or []:
                for i in g.get("ids") or []:
                    sev_by_id[i] = g.get("max_severity") or ""
            for v in pkg.get("vulnerabilities") or []:
                fixed = sorted({ev["fixed"] for a in v.get("affected") or [] for r in a.get("ranges") or []
                                for ev in r.get("events") or [] if "fixed" in ev})
                symbols = sorted({s for a in v.get("affected") or []
                                  for imp in ((a.get("ecosystem_specific") or {}).get("imports") or [])
                                  for s in imp.get("symbols") or []})
                out.append(Candidate(
                    id=cand_id("osv", p.get("name"), p.get("version"), v["id"]),
                    source="osv", title=f"{v['id']} in {p.get('name')}@{p.get('version')}: {v.get('summary', '')}".strip(),
                    file=lockfile, package=p.get("name"), symbol=symbols[0] if len(symbols) == 1 else None,
                    extra={"advisory": v["id"], "aliases": v.get("aliases") or [], "version": p.get("version"),
                           "ecosystem": p.get("ecosystem"), "fixed": fixed, "cvss": sev_by_id.get(v["id"], ""),
                           "symbols": symbols}))
    return out


def parse_grype(raw: str | dict, root: str | None = None) -> list[Candidate]:
    """grype `-o json`."""
    d = json.loads(raw) if isinstance(raw, str) else raw
    out = []
    for m in d.get("matches") or []:
        v, a = m.get("vulnerability") or {}, m.get("artifact") or {}
        aliases = [r.get("id") for r in m.get("relatedVulnerabilities") or [] if r.get("id")]
        locs = [rel(l.get("path", ""), root) for l in a.get("locations") or []]
        out.append(Candidate(
            id=cand_id("grype", a.get("name"), a.get("version"), v.get("id")),
            source="grype", title=f"{v.get('id')} in {a.get('name')}@{a.get('version')}: {v.get('description', '')[:160]}",
            file=locs[0] if locs else None, package=a.get("name"),
            extra={"advisory": v.get("id"), "aliases": aliases, "version": a.get("version"), "ecosystem": a.get("type"),
                   "fixed": (v.get("fix") or {}).get("versions") or [], "severity": (v.get("severity") or "").lower()}))
    return out


# ---- secrets (values never stored) ----------------------------------------------

def parse_gitleaks(raw: str | list, root: str | None = None) -> list[Candidate]:
    """gitleaks `--report-format json` (run with --redact; we redact again regardless)."""
    d = json.loads(raw or "[]") if isinstance(raw, str) else raw
    out = []
    for f in d or []:
        path = rel(f.get("File", ""), root)
        out.append(Candidate(
            id=cand_id("gitleaks", path, f.get("StartLine"), f.get("RuleID")),
            source="gitleaks", title=f"possible secret ({f.get('RuleID')})", file=path, line=f.get("StartLine"),
            extra={"rule": f.get("RuleID"), "redacted": redact(f.get("Secret") if f.get("Secret") != "REDACTED" else None),
                   "commit": f.get("Commit") or None, "verified": False}))
    return out


def parse_trufflehog(raw: str, root: str | None = None) -> list[Candidate]:
    """trufflehog `filesystem --json --no-verification` (one JSON object per line)."""
    out = []
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        f = json.loads(line)
        if "DetectorName" not in f:
            continue  # log lines
        meta = ((f.get("SourceMetadata") or {}).get("Data") or {})
        fs = meta.get("Filesystem") or meta.get("Git") or {}
        path = rel(fs.get("file", ""), root)
        out.append(Candidate(
            id=cand_id("trufflehog", path, fs.get("line"), f.get("DetectorName")),
            source="trufflehog", title=f"possible secret ({f.get('DetectorName')})", file=path, line=fs.get("line"),
            extra={"rule": f.get("DetectorName"), "redacted": redact(f.get("Raw")), "verified": False}))
    return out


def dedupe_secrets(cands: list[Candidate]) -> list[Candidate]:
    seen, out = set(), []
    for c in cands:
        if c.source in ("gitleaks", "trufflehog"):
            k = (c.file, c.line)
            if k in seen:
                continue
            seen.add(k)
        out.append(c)
    return out


# ---- SAST (our rules only) -----------------------------------------------------

def parse_semgrep(raw: str | dict, root: str | None = None) -> list[Candidate]:
    d = json.loads(raw) if isinstance(raw, str) else raw
    out = []
    for r in d.get("results") or []:
        rule = r.get("check_id", "").split(".")[-1]
        path = rel(r.get("path", ""), root)
        line = (r.get("start") or {}).get("line")
        ex = r.get("extra") or {}
        md = ex.get("metadata") or {}
        out.append(Candidate(
            id=cand_id(f"semgrep:{rule}", path, line), source=f"semgrep:{rule}",
            title=ex.get("message", rule).strip(), file=path, line=line, snippet=ex.get("lines", ""),
            extra={"cwe": md.get("cwe"), "class": md.get("class"), "severity": (ex.get("severity") or "").lower(),
                   "dataflow": bool(ex.get("dataflow_trace"))}))
    return out


# ---- Cisco mcp-scanner (local analyzers only) ------------------------------------

def parse_cisco(raw: str | dict | list) -> list[Candidate]:
    """Accepts the scanner's JSON results: a list of per-tool results or {"scan_results": [...]}.

    Field names vary across versions, so be tolerant: look for tool name + findings with
    severity/threat names, and skip SAFE results."""
    d = json.loads(raw) if isinstance(raw, str) else raw
    items = d if isinstance(d, list) else (d.get("scan_results") or d.get("results") or d.get("tools") or [])
    out = []
    for it in items:
        tool = it.get("tool_name") or it.get("name") or it.get("tool")
        findings = it.get("findings") or []
        if isinstance(findings, dict):  # {analyzer: {...}}
            findings = [{"analyzer": k, **(v if isinstance(v, dict) else {"detail": v})} for k, v in findings.items()]
        for f in findings:
            sev = str(f.get("severity") or f.get("threat_level") or "").lower()
            if sev in ("", "safe", "none", "info"):
                continue
            names = f.get("threat_names") or f.get("threats") or [f.get("threat_name") or f.get("summary") or "finding"]
            out.append(Candidate(
                id=cand_id("cisco", tool, f.get("analyzer"), names), source="cisco-mcp-scanner",
                title=f"{', '.join(map(str, names))} ({f.get('analyzer', 'yara')})", tool=tool,
                extra={"severity": sev, "analyzer": f.get("analyzer"), "summary": f.get("summary")}))
    return out
