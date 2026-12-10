"""plumbline-trust connector: an MCP server (stdio) that lets an agent or directory check MCP servers.

Tools
  lookup_verdict(server)   latest published verdict for "npm:pkg" / "pypi:pkg" (signed, reviewed only)
  check_server(tools)      local tool-description checks (hidden instructions, unicode/ANSI tricks,
                           exfil hints, shadowing) on a tools/list payload; runs offline
Verdicts come from PLUMBLINE_TRUST_INDEX_URL (public JSON index of signed records) or PLUMBLINE_TRUST_INDEX_FILE.
All tools are read-only; lookup_verdict makes one GET to the index host.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request

from .rules.description_checks import check_server as _check

DEFAULT_INDEX_URL = "https://plumblinesecurity.com/data/index.json"
INDEX_URL = os.environ.get("PLUMBLINE_TRUST_INDEX_URL") or (
    "" if os.environ.get("PLUMBLINE_TRUST_INDEX_FILE") else DEFAULT_INDEX_URL)
INDEX_FILE = os.environ.get("PLUMBLINE_TRUST_INDEX_FILE", "")
PROTOCOL = "2025-11-25"

TOOLS = [
    {"name": "lookup_verdict",
     "description": "Look up the latest independently verified plumbline-trust verdict for an MCP server package "
                    "(e.g. 'npm:@modelcontextprotocol/server-filesystem'). Returns verdict, version, "
                    "label verification results and a link to the signed record.",
     "inputSchema": {"type": "object", "properties": {"server": {"type": "string"}}, "required": ["server"]},
     "annotations": {"readOnlyHint": True, "openWorldHint": True, "idempotentHint": True}},
    {"name": "check_server",
     "description": "Check an MCP server's tool definitions (a tools/list result) for tool-poisoning patterns: "
                    "hidden instructions, invisible unicode, ANSI escapes, secret solicitation, exfiltration hints, "
                    "cross-tool shadowing. Runs locally.",
     "inputSchema": {"type": "object", "properties": {
         "tools": {"type": "array", "items": {"type": "object"}},
         "instructions": {"type": "string"}}, "required": ["tools"]},
     "annotations": {"readOnlyHint": True, "openWorldHint": False, "idempotentHint": True}},
]


def _index() -> dict:
    if INDEX_FILE:
        return json.load(open(INDEX_FILE))
    if INDEX_URL:
        with urllib.request.urlopen(INDEX_URL, timeout=10) as r:
            return json.loads(r.read())
    return {}


def lookup_verdict(server: str) -> dict:
    idx = _index()
    if not idx:
        return {"server": server, "status": "no-index-configured"}
    e = (idx.get("servers") or {}).get(server)
    if not e:
        return {"server": server, "status": "not-reviewed",
                "note": "No published verdict. Absence of a verdict is not a safety signal."}
    out = {"server": server, "status": "reviewed", **e}
    rec = out.get("record")
    if INDEX_URL and isinstance(rec, str) and not rec.startswith(("http://", "https://")):
        out["record"] = INDEX_URL.rsplit("/", 1)[0] + "/" + rec   # absolute link to the signed record
    return out


def check_server(tools: list, instructions: str | None = None) -> dict:
    hits = _check(tools, instructions)
    return {"tools_checked": len(tools), "findings": [h.__dict__ for h in hits],
            "high": sum(h.severity == "high" for h in hits)}


def handle(msg: dict):
    m, p = msg.get("method"), msg.get("params") or {}
    if m == "initialize":
        return {"protocolVersion": PROTOCOL, "capabilities": {"tools": {}},
                "serverInfo": {"name": "plumbline-trust", "version": "0.1.2"}}
    if m == "tools/list":
        return {"tools": TOOLS}
    if m == "tools/call":
        args = p.get("arguments") or {}
        try:
            out = lookup_verdict(**args) if p["name"] == "lookup_verdict" else \
                check_server(**args) if p["name"] == "check_server" else None
            if out is None:
                raise KeyError(p["name"])
            return {"content": [{"type": "text", "text": json.dumps(out, indent=1)}],
                    "structuredContent": out, "isError": False}
        except Exception as e:
            return {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}
    if m == "ping":
        return {}
    raise NotImplementedError(m)


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        msg = json.loads(line)
        if msg.get("id") is None:
            continue  # notifications
        try:
            out = {"jsonrpc": "2.0", "id": msg["id"], "result": handle(msg)}
        except NotImplementedError as e:
            out = {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": f"method not found: {e}"}}
        except Exception as e:
            out = {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": str(e)}}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
