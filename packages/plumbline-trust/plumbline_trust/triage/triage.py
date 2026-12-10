"""Stage 4: triage, deterministic part. Haiku triage lives in ``llm_triage.py``.

Input: normalized scanner findings + description-check hits + the code index.
Output: each candidate labelled false_positive | needs_deep | likely, with a reason.

This module is public-safe: it is vendored verbatim into the free ``plumbline-trust``
CLI, so it must not import any internal-only module (budget, llm, deep, sandbox, ...).
The LLM triage path is kept separate in ``llm_triage.py`` precisely to preserve that.
"""

# Vendored from pipeline/plumbline_trust/triage/triage.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class Label(str, Enum):
    false_positive = "false_positive"
    needs_deep = "needs_deep"
    likely = "likely"


@dataclass
class Candidate:
    id: str
    source: str              # osv | grype | semgrep:<rule> | desc:<rule> | gitleaks | behavior
    title: str
    file: str | None = None
    line: int | None = None
    package: str | None = None
    symbol: str | None = None  # vulnerable function, if the advisory names one
    tool: str | None = None
    snippet: str = ""
    label: Label | None = None
    reason: str = ""
    extra: dict = field(default_factory=dict)


# ---- deterministic reachability for dependency CVEs ---------------------------

JS_IMPORT = re.compile(r"""(?:require\(\s*['"]([^'"]+)['"]\s*\)|from\s+['"]([^'"]+)['"]|import\s+['"]([^'"]+)['"])""")
PY_IMPORT = re.compile(r"^\s*(?:from\s+([\w\.]+)\s+import|import\s+([\w\.]+))", re.M)
SKIP_DIRS = {"node_modules", ".git", "dist", "build", "__pycache__", ".venv", "venv", "test", "tests", "__tests__"}


def source_files(root: Path) -> list[Path]:
    out = []
    for p in root.rglob("*"):
        # SKIP_DIRS is matched on the path *relative to the project root*: the root itself may live
        # under a directory named e.g. "build" or "tests".
        if p.is_file() and p.suffix in (".js", ".mjs", ".cjs", ".ts", ".mts", ".py") and \
                not (set(p.relative_to(root).parts[:-1]) & SKIP_DIRS):
            out.append(p)
    return out


def imported_modules(root: Path) -> set[str]:
    mods: set[str] = set()
    for p in source_files(root):
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        if p.suffix == ".py":
            for a, b in PY_IMPORT.findall(text):
                mods.add((a or b).split(".")[0].lower().replace("_", "-"))
        else:
            for a, b, c in JS_IMPORT.findall(text):
                m = a or b or c
                if m.startswith("."):
                    continue
                parts = m.split("/")
                mods.add("/".join(parts[:2]) if m.startswith("@") else parts[0])
    return mods


def symbol_referenced(root: Path, symbol: str) -> bool:
    rx = re.compile(rf"\b{re.escape(symbol)}\b")
    return any(rx.search(p.read_text(errors="ignore")) for p in source_files(root))


def deterministic_triage(cands: list[Candidate], src_root: Path) -> list[Candidate]:
    """Label what can be decided without a model. Leaves label=None for the rest."""
    mods = imported_modules(src_root)
    for c in cands:
        if c.source in ("osv", "grype") and c.package:
            pkg = c.package.lower().replace("_", "-")
            if pkg not in mods:
                c.label, c.reason = Label.false_positive, "present-only: package not imported by server code (may be transitive)"
                c.extra["reachability"] = "present-only"
            elif c.symbol and not symbol_referenced(src_root, c.symbol):
                c.label, c.reason = Label.false_positive, f"present-only: {c.symbol} not referenced"
                c.extra["reachability"] = "present-only"
            else:
                c.extra["reachability"] = "unknown"   # imported; needs a look
        elif c.source == "behavior":
            c.label, c.reason = Label.likely, "observed at runtime in sandbox"
    return cands
