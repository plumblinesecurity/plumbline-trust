"""`plumbline-trust`: the free, open-source CLI.

  plumbline-trust scan <path | npm:pkg[@ver] | pypi:pkg[==ver]> [--sarif out.sarif] [--tools tools.json]
      Open-source scanners (OSV, Grype, Gitleaks, TruffleHog --no-verification, Semgrep CE with
      plumbline-trust's own MCP rules) + tool-description checks. No LLM by default; nothing about your
      server leaves your machine except the scanners' own vulnerability-database lookups. Never
      executes the target. Deterministic in v0, with no LLM (an optional bring-your-own-key LLM
      description check returns in v0.1). Degrades gracefully when a scanner binary is absent
      (they ship in the plumbline-trust Docker image / GitHub Action).

  plumbline-trust lookup <npm:pkg | pypi:pkg>
      Independently verified, signed public verdict for a server, from the published dataset
      (falls back to a local checkout). Absence of a verdict is not a safety signal.

  plumbline-trust verify-log
      Fetch the public transparency log and cryptographically verify it: signed tree head,
      Merkle inclusion proofs for every entry, and a consistency proof against an earlier size.

  plumbline-trust verify-record <entry.json> <proof.json> <sth.json> <pubkey.pem>
      Verify one record's inclusion proof against a signed tree head (offline, from files).

Exit code: 1 if any error-level result (so CI fails), else 0.
"""

# Vendored from pipeline/plumbline_trust/public/cli.py - do not edit here.
# Re-sync with `python cli/sync_public_package.py` from the monorepo root.
# Source of truth is the internal monorepo; local edits are overwritten.

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import typer

from ..triage.triage import deterministic_triage

app = typer.Typer(no_args_is_help=True, help="plumbline-trust: free security checks for MCP servers")
VERSION = "0.1.0"


def _resolve(target: str, work: Path) -> tuple[Path, Path]:
    """Return (src_dir, deps_root) for a local path or a package spec. Packages are downloaded, not run."""
    if target.startswith(("npm:", "pypi:")):
        from ..bundle.bundle import build
        eco, rest = target.split(":", 1)
        if eco == "npm":
            pkg, _, ver = rest.rpartition("@") if rest.count("@") > (1 if rest.startswith("@") else 0) else (rest, "", "latest")
        else:
            pkg, _, ver = rest.partition("==")
            if not ver:
                import httpx
                ver = httpx.get(f"https://pypi.org/pypi/{pkg}/json", timeout=30).json()["info"]["version"]
        b = build(eco, pkg, ver, work)
        return b.dir / b.src_dir, b.dir
    p = Path(target).resolve()
    if not p.exists():
        raise typer.BadParameter(f"{target}: not a path or npm:/pypi: spec")
    return p, p


@app.command()
def scan(target: str, sarif: Path = typer.Option(None, help="write SARIF 2.1.0 here"),
         tools: Path = typer.Option(None, help="tools/list JSON to check descriptions"),
         json_out: Path = typer.Option(None, "--json", help="write raw findings JSON")):
    """Scan an MCP server's code, dependencies, secrets and tool descriptions."""
    from ..scanners.run import run_all
    from .sarif import to_sarif
    with tempfile.TemporaryDirectory(prefix="plumbline-trust-") as td:
        src, deps = _resolve(target, Path(td))
        t = json.loads(tools.read_text()) if tools else {}
        tool_list = t.get("tools") if isinstance(t, dict) else t
        instructions = t.get("instructions") if isinstance(t, dict) else None
        res = run_all(src, Path(td) / "out", tools=tool_list, instructions=instructions,
                      skip=set() if tool_list else {"cisco"}, deps_root=deps)
        deterministic_triage(res.candidates, src)
        # v0 is deterministic and offline-by-default: no LLM. The optional bring-your-own-key
        # LLM description check (public/llm_desc.py) returns in v0.1.

    # A scanner binary that is simply absent is a degraded run, not a failure: report it clearly.
    missing = {k: v for k, v in res.errors.items() if "not installed" in v}
    real_errors = {k: v for k, v in res.errors.items() if k not in missing}

    shown = [c for c in res.candidates if c.extra.get("reachability") != "present-only"]
    hidden = len(res.candidates) - len(shown)
    for c in shown:
        where = f"{c.file}:{c.line}" if c.file else (c.tool or "")
        typer.echo(f"{c.source:34s} {where:40s} {c.title[:90]}")
    typer.echo(f"\n{len(shown)} findings ({hidden} dependency advisories hidden as present-only: package not imported)")
    if missing:
        typer.echo(f"note: {len(missing)} scanner(s) not installed locally and skipped ({', '.join(sorted(missing))}); "
                   f"they run in the plumbline-trust Docker image / GitHub Action. Ran MCP rules + description checks.")
    if real_errors:
        typer.echo(f"scanner errors: {list(real_errors)}")

    doc = to_sarif(res.candidates, tool_version=VERSION)
    if sarif:
        sarif.write_text(json.dumps(doc, indent=1))
        typer.echo(f"wrote SARIF -> {sarif}")
    if json_out:
        from dataclasses import asdict
        json_out.write_text(json.dumps([asdict(c) for c in res.candidates], indent=1, default=str))
    errors = [r for r in doc["runs"][0]["results"] if r["level"] == "error"
              and "present-only" not in r["message"]["text"]]
    raise typer.Exit(1 if errors else 0)


@app.command()
def lookup(server: str, json_out: bool = typer.Option(False, "--json", help="print the raw record summary"),
           offline: bool = typer.Option(False, help="local dataset only; never hit the network"),
           data_dir: Path = typer.Option(None, help="local dataset directory (default web/public/data)")):
    """Look up the published, signed verdict for an MCP server (e.g. npm:@scope/pkg)."""
    from ._data import fetch_json
    try:
        idx, src = fetch_json("index.json", offline=offline, data_dir=data_dir)
    except RuntimeError as e:
        typer.echo(f"could not load the verdict index: {e}")
        raise typer.Exit(2)
    entry = (idx.get("servers") or {}).get(server)
    if not entry:
        typer.echo(f"{server}: no published verdict. Absence of a verdict is not a safety signal.\n"
                   f"(index from {src}; {len(idx.get('servers') or {})} servers published)")
        raise typer.Exit(0)
    if json_out:
        typer.echo(json.dumps(entry, indent=1))
        raise typer.Exit(0)
    typer.echo(f"{server}")
    typer.echo(f"  verdict:   {entry.get('verdict')}  (version {entry.get('version')}, log #{entry.get('log_index')})")
    typer.echo(f"  reviewer:  {entry.get('reviewer')}   issued {entry.get('issued_at')}")
    typer.echo(f"  tools:     {entry.get('tools')}   label checks: {entry.get('label_checks')}   "
               f"mismatches: {len(entry.get('label_mismatches') or [])}")
    for m in (entry.get("label_mismatches") or [])[:8]:
        typer.echo(f"    label mismatch: {m}")
    for n in (entry.get("notes") or [])[:5]:
        typer.echo(f"    note: {n}")
    typer.echo(f"  record:    {src.rsplit('/', 1)[0]}/{entry.get('record')}")
    raise typer.Exit(0)


def _public_leaf_hashes(entries_text: str) -> list[bytes]:
    """Leaf hashes from a published entries.jsonl. Entries under coordinated disclosure publish
    only their precomputed leaf hash; full entries are hashed with the same leaf rule."""
    from ..record.canonical import canonical_bytes
    from ..tlog import merkle
    leaves = []
    for line in entries_text.splitlines():
        line = line.strip()
        if not line:
            continue
        e = json.loads(line)
        if "leaf_hash" in e and "withheld" in e:
            leaves.append(bytes.fromhex(e["leaf_hash"]))
        else:
            leaves.append(merkle.leaf_hash(canonical_bytes(e)))
    return leaves


@app.command("verify-log")
def verify_log(offline: bool = typer.Option(False, help="local dataset only; never hit the network"),
               data_dir: Path = typer.Option(None, help="local dataset directory (default web/public/data)")):
    """Fetch and verify the public transparency log: signed tree head, inclusion and consistency proofs."""
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from ..tlog import merkle
    from ..tlog.log import verify_sth
    from ._data import fetch, fetch_json
    try:
        sth, src = fetch_json("log/sth.json", offline=offline, data_dir=data_dir)
        entries_text = fetch("log/entries.jsonl", offline=offline, data_dir=data_dir)[0].decode()
        pub_doc = fetch_json("log/pubkey.json", offline=offline, data_dir=data_dir)[0]
    except RuntimeError as e:
        typer.echo(f"could not load the public log: {e}")
        raise typer.Exit(2)

    typer.echo(f"log source: {src.rsplit('/', 2)[0]}/log/  (tree_size={sth['tree_size']})")
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_doc["raw_b64"]))
    ok = True

    if verify_sth(sth, pub):
        typer.echo("OK   signed tree head signature valid")
    else:
        typer.echo("FAIL signed tree head signature INVALID")
        ok = False

    leaves = _public_leaf_hashes(entries_text)
    size = sth["tree_size"]
    root = bytes.fromhex(sth["root_hash"])
    if len(leaves) != size:
        typer.echo(f"FAIL entry count {len(leaves)} != tree_size {size}")
        ok = False
    elif merkle.root_from_leaf_hashes(leaves) == root:
        typer.echo(f"OK   recomputed root over {size} entries matches the signed tree head")
    else:
        typer.echo("FAIL recomputed root does NOT match the signed tree head")
        ok = False

    if len(leaves) == size and size:
        bad = [i for i in range(size)
               if not merkle.verify_inclusion(leaves[i], i, size, merkle.inclusion_proof(i, leaves), root)]
        if bad:
            typer.echo(f"FAIL inclusion proof failed for {len(bad)} entries (e.g. #{bad[0]})")
            ok = False
        else:
            typer.echo(f"OK   inclusion proofs verify for all {size} entries")

        if size >= 2:
            cons_ok = True
            for first in sorted({1, size // 2, size - 1}):
                sub = merkle.root_from_leaf_hashes(leaves[:first])
                proof = merkle.consistency_proof(first, leaves)
                if not merkle.verify_consistency(first, size, sub, root, proof):
                    cons_ok = False
            if cons_ok:
                typer.echo(f"OK   consistency proofs verify (earlier sizes are prefixes of size {size})")
            else:
                typer.echo("FAIL consistency proof failed")
                ok = False

    typer.echo("\nlog verified" if ok else "\nLOG VERIFICATION FAILED")
    raise typer.Exit(0 if ok else 2)


@app.command("verify-record")
def verify_record(entry: Path, proof: Path, sth: Path, pubkey: Path):
    """Verify one record's inclusion proof against a signed tree head, from local files."""
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    from ..record.canonical import canonical_bytes
    from ..tlog import merkle
    from ..tlog.log import verify_sth
    s = json.loads(sth.read_text())
    pub = load_pem_public_key(pubkey.read_bytes())
    if not verify_sth(s, pub):
        typer.echo("FAIL: tree head signature invalid")
        raise typer.Exit(2)
    p = json.loads(proof.read_text())
    leaf = merkle.leaf_hash(canonical_bytes(json.loads(entry.read_text())))
    ok = merkle.verify_inclusion(leaf, p["index"], p["tree_size"], [bytes.fromhex(h) for h in p["path"]],
                                 bytes.fromhex(s["root_hash"]))
    typer.echo("OK: included in signed log" if ok else "FAIL: inclusion proof does not match")
    raise typer.Exit(0 if ok else 2)


if __name__ == "__main__":
    app()
