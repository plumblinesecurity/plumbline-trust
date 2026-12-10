"""Shared plumbing for scanner wrappers.

Every wrapper has two halves:
  run_<tool>(src_dir, out_dir) -> Path   runs the pinned binary, writes raw JSON to out_dir (kept as evidence)
  parse_<tool>(raw_json) -> list[Candidate]   pure function, unit-tested on recorded outputs

Scanners run in the plumbline-trust-pipeline image only. They read target source; they never execute it.
"""

# Vendored from pipeline/plumbline_trust/scanners/base.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

from ..triage.triage import Candidate

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1, "negligible": 0, "unknown": 0}


class ScannerError(RuntimeError):
    pass


def run_tool(argv: list[str], out: Path, *, timeout: int = 900, ok_codes=(0,), stdout_is_report=True,
             env: dict | None = None) -> Path:
    """Run a scanner; write its stdout (the JSON report) to `out`. Raises ScannerError on unexpected exit."""
    out.parent.mkdir(parents=True, exist_ok=True)
    full_env = {**os.environ, **(env or {})}
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=full_env)
    except FileNotFoundError:
        # The scanners ship in the plumbline-trust-pipeline Docker image; the free CLI degrades
        # to its MCP rules + description checks when a binary is not on PATH.
        raise ScannerError(f"{argv[0]}: not installed (scanners run in the plumbline-trust Docker image / GitHub Action)")
    if r.returncode not in ok_codes:
        raise ScannerError(f"{argv[0]} exit {r.returncode}: {r.stderr[-1500:]}")
    if stdout_is_report:
        out.write_text(r.stdout)
    (out.with_suffix(".stderr")).write_text(r.stderr[-20000:])
    return out


def cand_id(source: str, *parts) -> str:
    """Stable id so re-runs and cross-version diffs line up."""
    h = hashlib.sha256(json.dumps([source, *parts], default=str).encode()).hexdigest()[:10]
    return f"{source.split(':')[0]}-{h}"


def rel(path: str, root: str | Path | None) -> str:
    if root and path.startswith(str(root)):
        path = path[len(str(root)):]
    return path.lstrip("/")


def redact(secret: str | None) -> str:
    """Never keep a secret value: first 4 chars + length + hash prefix (enough to dedupe, not to use)."""
    if not secret:
        return ""
    return f"{secret[:4]}…(len={len(secret)},sha256:{hashlib.sha256(secret.encode()).hexdigest()[:8]})"


def dedupe_vulns(cands: list[Candidate]) -> list[Candidate]:
    """OSV and Grype report the same advisory; keep one per (package, advisory-or-alias), merge sources."""
    seen: dict[tuple, Candidate] = {}
    out = []
    for c in cands:
        if c.source not in ("osv", "grype"):
            out.append(c)
            continue
        ids = {c.extra.get("advisory")} | set(c.extra.get("aliases", []))
        key_hits = [seen[(c.package, i)] for i in ids if (c.package, i) in seen]
        if key_hits:
            keep = key_hits[0]
            keep.extra.setdefault("also_reported_by", []).append(c.source)
            continue
        for i in ids:
            seen[(c.package, i)] = c
        out.append(c)
    return out
