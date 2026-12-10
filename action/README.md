# plumbline-trust GitHub Action

```yaml
name: plumbline-trust
on: [push, pull_request]
permissions: {contents: read, security-events: write}
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: plumblinesecurity/plumbline-trust-action@v0
        with: {path: ., sarif: plumbline-trust.sarif}
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: {sarif_file: plumbline-trust.sarif}
```

Before publishing: push the pipeline image to `ghcr.io/plumblinesecurity/plumbline-trust:<version>`.
Findings: dependency advisories (with present-only reachability), secrets (never verified, redacted),
plumbline-trust MCP rules (shell/path/SSRF/deserialization/env-exfil taint from tool arguments), and tool
description poisoning checks.
