"""Leak guard: the public package must never pull in the internal pipeline.

Two checks:
  1. Static: no vendored source file imports a known internal-only module.
  2. Runtime: importing the whole package and loading the CLI commands brings no
     `plumbline_trust.<internal>` module into sys.modules.

If this fails, an internal import crept into the vendored tree and the next re-sync (or a hand
edit) is about to leak the internal methodology into a public release. Run from this package dir:
`pip install -e . && pytest`.
"""
from __future__ import annotations

import ast
import importlib
import pkgutil
import sys
from pathlib import Path

import plumbline_trust

INTERNAL = {"budget", "llm", "deep", "sandbox", "disclosure", "confirm", "runner",
            "review", "report", "inventory", "corpus", "drift", "labels"}

PKG_ROOT = Path(plumbline_trust.__file__).resolve().parent


def _internal_import(node: ast.AST) -> str | None:
    if isinstance(node, ast.ImportFrom):
        # relative `from ..budget import x`  → module is "budget" with level >= 2
        head = (node.module or "").split(".")[0]
        if node.level >= 2 and head in INTERNAL:
            return head
        if (node.module or "").startswith("plumbline_trust."):
            seg = node.module.split(".")[1]
            if seg in INTERNAL:
                return seg
    if isinstance(node, ast.Import):
        for a in node.names:
            if a.name.startswith("plumbline_trust."):
                seg = a.name.split(".")[1]
                if seg in INTERNAL:
                    return seg
    return None


def test_no_internal_imports_in_source():
    offenders = []
    for py in PKG_ROOT.rglob("*.py"):
        tree = ast.parse(py.read_text())
        for node in ast.walk(tree):
            bad = _internal_import(node)
            if bad:
                offenders.append(f"{py.relative_to(PKG_ROOT)} -> {bad}")
    assert not offenders, "vendored files import internal-only modules: " + ", ".join(offenders)


def test_importing_all_submodules_pulls_no_internal():
    for mod in pkgutil.walk_packages(plumbline_trust.__path__, "plumbline_trust."):
        importlib.import_module(mod.name)
    leaked = sorted(m for m in sys.modules
                    if m.startswith("plumbline_trust.") and m.split(".")[1] in INTERNAL)
    assert not leaked, f"importing the package loaded internal modules: {leaked}"


def test_cli_commands_load():
    # Importing the CLI module wires up every command callback; if any command's deferred
    # imports reached into the internal tree, this is where it would surface.
    from plumbline_trust.public import cli
    names = {c.name or c.callback.__name__ for c in cli.app.registered_commands}
    assert {"scan", "lookup"} <= {n.replace("_", "-") for n in names}
