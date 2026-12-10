# plumbline-trust-connector

mcp-name: io.github.plumblinesecurity/plumbline-trust-connector

An MCP server (stdio) that lets an agent or a directory check MCP servers against
[Plumbline](https://plumblinesecurity.com)'s independent, signed trust verdicts.

```
pip install plumbline-trust-connector
```

## Tools

- **`lookup_verdict(server)`** — the latest published, signed verdict for `npm:pkg` / `pypi:pkg`
  (reviewed servers only). Reads a public JSON index. Absence of a verdict is not a safety signal.
- **`check_server(tools, instructions?)`** — local, offline tool-description poisoning checks
  (hidden instructions, invisible unicode, ANSI escapes, secret solicitation, exfiltration hints,
  cross-tool shadowing) on a `tools/list` payload.

Both tools are read-only; `lookup_verdict` makes one GET to the index host
(`PLUMBLINE_TRUST_INDEX_URL`, default the Plumbline site).

This package has **no runtime dependencies**: the one check it runs is vendored, so installing it
never pulls in the full plumbline-trust pipeline. Apache-2.0 licensed.
