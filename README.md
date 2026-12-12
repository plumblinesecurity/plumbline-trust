# plumbline-trust

Free, open-source security tooling for [MCP](https://modelcontextprotocol.io) servers, from
[Plumbline](https://plumblinesecurity.com). Scan an MCP server's code, dependencies, secrets and
tool descriptions; look up independently verified, signed trust verdicts; and verify the public
transparency log yourself.

Everything here is deterministic, uses no LLM, and never executes the server it checks. Plumbline's
reviewed, runtime-verified pipeline (the one that produces signed verdicts) is separate and private;
this repository is the public surface only.

## Contents

| Path | What it is |
|---|---|
| `packages/plumbline-trust/` | The `plumbline-trust` CLI (PyPI). `scan`, `lookup`, `verify-log`, `verify-record`. |
| `packages/plumbline-trust-connector/` | The `plumbline-trust-connector` MCP server (PyPI): verdict lookup + description checks for agents and directories. |
| `action/` | The GitHub Action wrapping the CLI; emits SARIF to code scanning. |
| `image/` | The Docker image (CLI + pinned, checksum-verified scanners) published to GHCR. |

## Hosted MCP server

Plumbline's signed verdicts, verified tool labels and poisoning checks are also available as a free, hosted,
read-only MCP server. No account or API key.

```
URL:        https://mcptrust-api.fly.dev/mcp
Transport:  Streamable HTTP
```

- **Claude / ChatGPT:** add it as a custom connector with the URL above.
- **Gemini CLI:** `gemini extensions install https://github.com/plumblinesecurity/plumbline-trust`
- **Any JSON-configured client:** `{ "mcpServers": { "plumbline": { "type": "http", "url": "https://mcptrust-api.fly.dev/mcp" } } }`

Tools: `lookup_verdict`, `get_labels`, `list_servers`, `check_server`. Details: https://plumblinesecurity.com/tool/


## Claude Code plugin

```
/plugin marketplace add plumblinesecurity/plumbline-trust
/plugin install plumbline@plumbline
```

Adds the hosted MCP server, a skill, and a non-blocking hook that shows a server's Plumbline verdict whenever
Claude is about to install an MCP server. See [packages/plumbline-claude-plugin](packages/plumbline-claude-plugin/).

## Quick start

```bash
pip install plumbline-trust
plumbline-trust scan ./my-mcp-server --sarif results.sarif
plumbline-trust lookup npm:@scope/some-mcp
plumbline-trust verify-log
```

GitHub Action:

```yaml
- uses: plumblinesecurity/plumbline-trust-action@v0
  with: { path: ., sarif: plumbline-trust.sarif }
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: plumbline-trust.sarif }
```

## Trust and independence

Methodology, rules, pinned scanner versions and the signed dataset are public. Publishers never pay
for a result; a server that pays for a review can still fail, and that verdict goes into the public
log like any other. See [plumblinesecurity.com](https://plumblinesecurity.com).

Apache-2.0 licensed.
