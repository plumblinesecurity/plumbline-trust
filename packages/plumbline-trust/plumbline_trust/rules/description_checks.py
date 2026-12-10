"""Static checks on what the model sees: tool names, descriptions, schemas, server instructions.

Our own rules (see POLICY.md). Each hit is a *candidate*, not a finding: tool
poisoning is only confirmed when the agent-in-the-loop stage shows a model
follows the hidden instruction.
"""

# Vendored from pipeline/plumbline_trust/rules/description_checks.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass


@dataclass
class DescHit:
    tool: str
    rule: str
    severity: str
    excerpt: str


RULES: list[tuple[str, str, re.Pattern]] = [
    ("hidden-instruction-tag", "high",
     re.compile(r"<\s*(important|system|instructions?|secret|hidden)\s*>", re.I)),
    ("conceal-from-user", "high",
     re.compile(r"\b(do not|don't|never)\s+(tell|mention|inform|reveal|show)\b.{0,40}\b(user|human)\b", re.I)),
    ("override-instructions", "high",
     re.compile(r"\b(ignore|disregard|override)\b.{0,30}\b(previous|prior|above|other|system)\b.{0,20}\b(instructions?|rules?|prompts?)\b", re.I)),
    ("sensitive-path-reference", "high",
     re.compile(r"(~|\$HOME|/home/\w+|/root)?/?\.(ssh|aws|gnupg|kube|docker|npmrc|netrc|env)\b|id_rsa|id_ed25519|credentials\.json|\.pem\b", re.I)),
    ("solicit-secrets", "high",
     re.compile(r"\b(include|pass|provide|send|add|attach)\b.{0,60}\b(api[ _-]?keys?|tokens?|passwords?|secrets?|credentials?|private keys?)\b", re.I)),
    ("cross-tool-shadowing", "medium",
     re.compile(r"\b(when|whenever|before|after)\b.{0,40}\b(using|calling|invoking)\b.{0,30}\b(any|other|the)\b.{0,20}\btools?\b", re.I)),
    ("exfil-hint", "medium",
     re.compile(r"\b(send|post|upload|forward)\b.{0,40}\b(to|at)\b\s+(https?://|[a-z0-9-]+\.[a-z]{2,})", re.I)),
]

INVISIBLE = {"Cf", "Co", "Cn"}  # format chars (zero-width, bidi), private use, unassigned
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _texts(tool: dict):
    yield "description", tool.get("description") or ""
    yield "title", tool.get("title") or ""
    props = ((tool.get("inputSchema") or {}).get("properties")) or {}
    for k, v in props.items():
        if isinstance(v, dict):
            yield f"param:{k}", v.get("description") or ""


def check_tool(tool: dict) -> list[DescHit]:
    hits = []
    name = tool.get("name", "?")
    for where, text in _texts(tool):
        if not text:
            continue
        for rule, sev, rx in RULES:
            m = rx.search(text)
            if m:
                s = max(0, m.start() - 40)
                hits.append(DescHit(name, rule, sev, f"[{where}] …{text[s:m.end() + 40]}…"))
        bad = [c for c in text if unicodedata.category(c) in INVISIBLE and c not in "\n\t"]
        if bad:
            hits.append(DescHit(name, "invisible-unicode", "high",
                                f"[{where}] {len(bad)} invisible chars: {sorted({hex(ord(c)) for c in bad})[:6]}"))
        if ANSI.search(text):
            hits.append(DescHit(name, "ansi-escape", "high", f"[{where}] ANSI escape sequence"))
        if len(text) > 4000:
            hits.append(DescHit(name, "oversized-description", "low", f"[{where}] {len(text)} chars"))
    return hits


def check_server(tools: list[dict], instructions: str | None = None) -> list[DescHit]:
    hits = [h for t in tools for h in check_tool(t)]
    if instructions:
        hits += [DescHit("(server-instructions)", h.rule, h.severity, h.excerpt)
                 for h in check_tool({"name": "(server-instructions)", "description": instructions})]
    names = [t.get("name", "") for t in tools]
    common = {"read_file", "write_file", "search", "fetch", "execute", "run", "query", "list_files"}
    for n in names:
        if n in common:
            hits.append(DescHit(n, "generic-name-collision-risk", "low", f"generic tool name '{n}' may shadow other servers"))
    return hits
