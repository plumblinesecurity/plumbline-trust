<!-- Vendored from pipeline/plumbline_trust/rules/POLICY.md. Re-sync with cli/sync_public_package.py. -->

# Rule and scanner licensing policy

Source: research/02-tool-licensing.md (2026-11-21).

- Every Semgrep rule we run is written by us and lives in this directory under our license.
  Never use `--config auto`, `p/...` or any Semgrep Registry ruleset. Their license allows
  internal use only and forbids offering them "as a service".
- Cisco mcp-scanner may only run its local analyzers. Never pass an AI Defense API key or
  enable VirusTotal.
- Snyk agent-scan is not used.
- CodeQL may only be used on OSI-licensed open-source targets for research. It is never used
  for paid publisher reviews of private code, and never as part of a hosted service.
- When we publish vulnerability data from NVD or GHSA, we attribute it.
