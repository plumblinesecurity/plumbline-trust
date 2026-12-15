#!/usr/bin/env python3
"""PreToolUse hook: when a Bash command installs or launches an MCP server package, look up its Plumbline
verdict and hand it to Claude as context. Never blocks, fails open (no output on any error).

Privacy: only the package name is sent (to mcptrust-api.fly.dev), and only for `claude mcp add` commands or
npx/uvx packages whose name contains "mcp". Nothing else from the command is sent.
"""
import json
import re
import shlex
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://mcptrust-api.fly.dev"
PKG = re.compile(r"^(@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*$", re.I)


def packages(cmd: str):
    try:
        toks = shlex.split(cmd)
    except ValueError:
        return []
    is_add = "mcp" in toks and "add" in toks and any(t.endswith("claude") for t in toks[:2])
    out = []
    for i, t in enumerate(toks):
        eco = {"npx": "npm", "uvx": "pypi"}.get(t.rsplit("/", 1)[-1])
        if not eco:
            continue
        j = i + 1
        while j < len(toks) and toks[j].startswith("-"):
            j += 2 if toks[j] in ("-p", "--package", "--from", "--with") else 1
        if j >= len(toks):
            continue
        name = toks[j]
        name = re.sub(r"(?<=.)@[^/@]*$", "", name) if eco == "npm" else re.split(r"[=<>@\[]", name)[0]
        if PKG.match(name) and (is_add or "mcp" in name.lower()):
            out.append(f"{eco}:{name}")
    return out[:3]


def lookup(server: str) -> str:
    req = urllib.request.Request(f"{API}/verdict/{urllib.parse.quote(server, safe='@:/')}",
                                 headers={"User-Agent": "plumbline-claude-plugin/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=6) as r:
            v = json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return (f"Plumbline has no public verdict for {server}. That is not a safety signal either way; "
                    f"the server has not been publicly reviewed. A review can be requested at "
                    f"https://plumblinesecurity.com/publishers/?server={urllib.parse.quote(server, safe='@:/')}#request")
        raise
    page = (v.get("evidence") or {}).get("verdict_page", "").replace("?ref=api", "?ref=claude-plugin")
    mism = len(v.get("label_mismatches") or [])
    notes = "; ".join((v.get("notes") or [])[:2])
    version_note = f"{v['version_note']} " if v.get("version_note") else ""
    return (f"Plumbline verdict for {server}: {v['verdict']} (reviewed version {v['version']}, {v['tools']} tools, "
            f"{mism} tool label mismatch(es)). {notes + '. ' if notes else ''}{version_note}Full review: {page}")


def main():
    try:
        cmd = (json.load(sys.stdin).get("tool_input") or {}).get("command", "")
        msgs = [lookup(s) for s in packages(cmd)]
    except Exception:
        return
    if msgs:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                 "additionalContext": "\n".join(msgs)[:2000]}}))


if __name__ == "__main__":
    main()
