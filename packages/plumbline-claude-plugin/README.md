# Plumbline plugin for Claude Code

Checks MCP servers against Plumbline's signed, sandbox-verified verdicts before you install them.

```
/plugin marketplace add plumblinesecurity/plumbline-trust
/plugin install plumbline@plumbline
```

What it adds:

- **The Plumbline MCP server** (`https://mcptrust-api.fly.dev/mcp`): `lookup_verdict`, `get_labels`,
  `list_servers`, `check_server`, `audit_my_setup` (paste an MCP config, get a verdict for every server in it)
  and `watch_server` (email alerts when a verdict changes). Read-only, no account or key.
- **A skill** that has Claude look up a server's verdict when you add or ask about an MCP server.
- **A pre-install hook.** When Claude is about to run `claude mcp add ...`, or `npx`/`uvx` with an MCP package,
  the hook looks up the package and adds the verdict (or "no public verdict") to Claude's context. It never
  blocks a command, and it stays silent if the lookup fails or takes longer than 6 seconds.

Privacy: the hook sends only the package name (for example `npm:@playwright/mcp`) to `mcptrust-api.fly.dev`,
and only for `claude mcp add` commands or npx/uvx packages whose name contains "mcp". Nothing else from your
command is sent. See https://plumblinesecurity.com/privacy/.

Requires `python3` on your PATH for the hook. Without it, the MCP server and skill still work.

A missing verdict is never a safety signal: it means the server has not been publicly reviewed.
