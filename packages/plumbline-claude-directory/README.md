# Plumbline Check (Claude directory edition)

Adds the hosted Plumbline MCP server (`https://mcptrust-api.fly.dev/mcp`) and a skill that has Claude look up an
MCP server's signed, sandbox-verified verdict before you install or use it.

```
/plugin marketplace add plumblinesecurity/plumbline-trust
/plugin install plumbline-check@plumbline
```

This is the edition listed in the Claude directory. The full plugin, which also shows a verdict automatically
whenever Claude is about to install an MCP server, is in [../plumbline-claude-plugin](../plumbline-claude-plugin/).

Privacy: https://plumblinesecurity.com/privacy/. A missing verdict is never a safety signal.
