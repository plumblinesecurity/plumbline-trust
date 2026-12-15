# Installing the Plumbline MCP server

Plumbline is a hosted, read-only remote MCP server. Nothing needs to be installed, built or configured, and no
API key or account is required.

Add this server entry to the MCP settings (for Cline: `cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "plumbline": {
      "type": "streamableHttp",
      "url": "https://mcptrust-api.fly.dev/mcp",
      "disabled": false
    }
  }
}
```

If the client only supports a `url` field, use `https://mcptrust-api.fly.dev/mcp` with the Streamable HTTP transport.

To confirm it works, call `lookup_verdict` with `{"server": "npm:@playwright/mcp"}`. It should return
`status: reviewed` with a verdict and a link to the signed record.

Tools: `lookup_verdict`, `get_labels`, `list_servers`, `check_server`, `audit_my_setup`, `watch_server`. All are read-only. Docs:
https://plumblinesecurity.com/tool/
