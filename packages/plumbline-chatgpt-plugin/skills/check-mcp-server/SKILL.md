---
name: check-mcp-server
description: Check whether an MCP server is safe to install or use, using Plumbline's signed, sandbox-verified verdicts and its tool-poisoning scanner. Use when the user asks if an MCP server or package is safe, what its tools really do, wants to scan tool definitions for hidden instructions, or wants their whole MCP setup audited.
---

# Check an MCP server with Plumbline

Plumbline tests MCP servers by running every tool in an isolated sandbox and recording every file, process and
network action. Verdicts are signed and recorded in a public, append-only log.

## Steps

1. Identify the package. Use the form `npm:<package>` or `pypi:<package>`, for example
   `npm:@playwright/mcp`. If the user gives a GitHub URL or a bare name, ask which registry package they mean
   or try the most likely `npm:` name. Add the version when the user knows it: `npm:@playwright/mcp@0.0.87`
   or `pypi:mcp-server-fetch==2026.12.11`.
2. Call `lookup_verdict` with that identifier.
   - `reviewed`: report the verdict (pass, pass-with-notes or fail), the reviewed version, and the notes. Link
     the signed record. If the answer has a `version_note`, tell the user: the verdict covers only the reviewed version, which may not
     be the one they run.
   - `not-found`: say Plumbline has no public verdict for it. Never treat a missing verdict as a safety signal
     in either direction.
3. For a reviewed server, call `get_labels` when the user cares what tools actually do. Point out any tool whose
   declared readOnlyHint, destructiveHint or openWorldHint did not match observed behavior.
4. If the user pastes a `tools/list` payload or tool descriptions, call `check_server`. Present hits as
   candidates to review, not confirmed findings, and quote the rule that fired.
5. Use `list_servers` to show which servers have public verdicts, optionally filtered by verdict.
6. To check everything the user has installed, ask them to paste their MCP config file
   (`claude_desktop_config.json`, `.mcp.json`, or Cursor's or VS Code's `mcp.json`) and call `audit_my_setup`.
   The tool reads only each server's command and arguments and ignores API keys, but the user may remove keys
   before pasting. Summarize: how many servers have verdicts, any fail verdicts or label mismatches, which
   verdicts do not cover the version the user runs, and which servers cannot be checked (hosted, Docker, local).
7. If the user wants to know when a verdict is published or changes, call `watch_server` and share its link.

## Rules

- Do not send secrets or personal data to `check_server`; send only tool definitions.
- Never ask the user to paste API keys. For `audit_my_setup`, the config's command and arguments are enough.
- Keep the answer factual and cite the evidence link. Do not overstate: a pass means nothing harmful was
  observed for that version, not a guarantee.
