"""Stage 2/3: run every static scanner on one unpacked server version.

    run_all(src_dir, out_dir, tools=...) -> ScanResult

Raw reports are kept in out_dir (evidence, and for re-parsing after parser fixes). A
scanner that fails is recorded in `errors` and the stage continues: one broken tool
must not hide the others' findings.
"""

# Vendored from pipeline/plumbline_trust/scanners/run.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..rules.description_checks import check_server
from ..triage.triage import Candidate
from .base import ScannerError, cand_id, dedupe_vulns, run_tool
from .parsers import (dedupe_secrets, parse_cisco, parse_gitleaks, parse_grype, parse_osv, parse_semgrep,
                      parse_trufflehog)

RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "semgrep"


@dataclass
class ScanResult:
    candidates: list[Candidate] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    raw: dict[str, str] = field(default_factory=dict)   # scanner -> report path

    def by_source(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for c in self.candidates:
            k = c.source.split(":")[0]
            out[k] = out.get(k, 0) + 1
        return out


def _osv(src, out):
    p = run_tool(["osv-scanner", "scan", "source", "-r", "--format", "json", str(src)], out / "osv.json",
                 ok_codes=(0, 1, 128))  # 1 = vulns found, 128 = no lockfiles
    return parse_osv(p.read_text() or "{}", str(src)), p


def _grype(src, out):
    p = run_tool(["grype", f"dir:{src}", "-o", "json", "--quiet"], out / "grype.json")
    return parse_grype(p.read_text(), str(src)), p


def _gitleaks(src, out):
    p = out / "gitleaks.json"
    run_tool(["gitleaks", "dir", str(src), "--report-format", "json", "--report-path", str(p), "--redact",
              "--no-banner", "--exit-code", "0"], out / "gitleaks.stdout", stdout_is_report=False)
    return parse_gitleaks(p.read_text() if p.exists() else "[]", str(src)), p


def _trufflehog(src, out):
    # --no-verification: we never test whether a found credential works.
    p = run_tool(["trufflehog", "filesystem", str(src), "--no-verification", "--json", "--no-update"],
                 out / "trufflehog.jsonl")
    cands = parse_trufflehog(p.read_text(), str(src))
    # The raw report holds secret values; rewrite it redacted before it is stored.
    p.write_text("\n".join(json.dumps({"id": c.id, "file": c.file, "line": c.line, **c.extra}) for c in cands))
    return cands, p


def _semgrep(src, out):
    p = run_tool(["semgrep", "scan", "--config", str(RULES_DIR), "--json", "--metrics=off", "--disable-version-check",
                  "--no-git-ignore", "--timeout", "30", "--max-target-bytes", "2000000", str(src)],
                 out / "semgrep.json", ok_codes=(0, 1), env={"SEMGREP_SEND_METRICS": "off"})
    return parse_semgrep(p.read_text(), str(src)), p


def _cisco(tools: list[dict], out: Path):
    tf = out / "tools.json"
    tf.write_text(json.dumps({"tools": tools}))
    # Local YARA analyzer only: no AI Defense API, no LLM, no VirusTotal (licensing + data-egress policy).
    p = run_tool(["mcp-scanner", "--analyzers", "yara", "--format", "raw", "static", "--tools", str(tf)],
                 out / "cisco.json", env={"MCP_SCANNER_API_KEY": "", "MCP_SCANNER_LLM_API_KEY": ""})
    return parse_cisco(p.read_text()), p


def description_candidates(tools: list[dict], instructions: str | None) -> list[Candidate]:
    out = []
    for h in check_server(tools, instructions):
        out.append(Candidate(id=cand_id(f"desc:{h.rule}", h.tool, h.excerpt[:80]), source=f"desc:{h.rule}",
                             title=f"tool description: {h.rule}", tool=h.tool, snippet=h.excerpt,
                             extra={"severity": h.severity}))
    return out


def run_all(src: Path, out: Path, *, tools: list[dict] | None = None, instructions: str | None = None,
            skip: set[str] = frozenset(), deps_root: Path | None = None) -> ScanResult:
    """src = the server's own code (SAST, secrets). deps_root = bundle root with lockfile /
    requirements.txt + installed deps (dependency scanners); defaults to src."""
    out.mkdir(parents=True, exist_ok=True)
    res = ScanResult()
    steps = {"osv": _osv, "grype": _grype, "gitleaks": _gitleaks, "trufflehog": _trufflehog, "semgrep": _semgrep}
    for name, fn in steps.items():
        if name in skip:
            continue
        try:
            root = (deps_root or src) if name in ("osv", "grype") else src
            cands, path = fn(root, out)
            res.candidates += cands
            res.raw[name] = str(path)
        except (ScannerError, OSError, ValueError) as e:
            res.errors[name] = str(e)[:2000]
    if tools:
        if "cisco" not in skip:
            try:
                cands, path = _cisco(tools, out)
                res.candidates += cands
                res.raw["cisco"] = str(path)
            except (ScannerError, OSError, ValueError) as e:
                res.errors["cisco"] = str(e)[:2000]
        res.candidates += description_candidates(tools, instructions)
    res.candidates = dedupe_secrets(dedupe_vulns(res.candidates))
    return res
