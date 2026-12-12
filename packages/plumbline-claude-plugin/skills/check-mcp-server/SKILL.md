---
name: check-mcp-server
description: Check an MCP server with Plumbline's signed, sandbox-verified verdicts before installing or using it. Use when the user adds, installs or configures an MCP server (claude mcp add, .mcp.json, npx/uvx MCP packages), asks whether an MCP server is safe, what its tools really do, or wants tool definitions scanned for hidden instructions.
---

# Check an MCP server with Plumbline

Plumbline tests MCP servers by running every tool in an isolated sandbox and recording every file, process and
network action. Verdicts are signed and recorded in a public, append-only log.

## Steps

1. Identify the package. Use the form `npm:<package>` or `pypi:<package>`, for example
   `npm:@playwright/mcp`. If the user gives a GitHub URL or a bare name, ask which registry package they mean
   or try the most likely `npm:` name.
2. Call `lookup_verdict` with that identifier.
   - `reviewed`: report the verdict (pass, pass-with-notes or fail), the reviewed version, and the notes. Link
     the readable verdict page (`evidence.verdict_page`). If the user runs a different version, say the verdict covers only the reviewed version.
   - `not-found`: say Plumbline has no public verdict for it. Never treat a missing verdict as a safety signal
     in either direction. Share the `request_review` link if the user wants one.
3. For a reviewed server, call `get_labels` when the user cares what tools actually do. Point out any tool whose
   declared readOnlyHint, destructiveHint or openWorldHint did not match observed behavior.
4. If the user pastes a `tools/list` payload or tool descriptions, call `check_server`. Present hits as
   candidates to review, not confirmed findings, and quote the rule that fired.
5. Use `list_servers` to show which servers have public verdicts, optionally filtered by verdict.

## When installing a server

If the user is adding an MCP server (for example `claude mcp add`, editing `.mcp.json`, or an `npx`/`uvx`
MCP package), look up its verdict first and mention it in one or two sentences before continuing. If the
plugin's hook already added a Plumbline verdict to the context, use that instead of calling the tool again.
Do not refuse or block an install because of a missing verdict; the user decides.

## Rules

- Do not send secrets or personal data to `check_server`; send only tool definitions.
- Keep the answer factual and cite the evidence link. Do not overstate: a pass means nothing harmful was
  observed for that version, not a guarantee.
