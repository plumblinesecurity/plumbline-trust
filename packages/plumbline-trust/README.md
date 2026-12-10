# plumbline-trust

Free, open-source security checks for [MCP](https://modelcontextprotocol.io) servers, from
[Plumbline](https://plumblinesecurity.com). It scans an MCP server's code, dependencies, secrets
and tool descriptions, and looks up independently verified, signed public verdicts. It is
deterministic, uses no LLM by default, and never executes the server it checks.

```
pip install plumbline-trust
```

## Commands

```
plumbline-trust scan <path | npm:pkg[@ver] | pypi:pkg[==ver]> [--sarif out.sarif] [--tools tools.json]
```
Runs open-source scanners (OSV, Grype, Gitleaks, TruffleHog `--no-verification`, Semgrep CE with
plumbline-trust's own MCP rules) plus tool-description poisoning checks. Dependency findings are
marked present-only when the vulnerable package is not imported by the server's code. Writes SARIF
for GitHub code scanning. Exits non-zero when there is an error-level finding, so it fails CI.
Scanner binaries that are not installed locally are skipped with a note; they ship in the
plumbline-trust Docker image and GitHub Action.

```
plumbline-trust lookup <npm:pkg | pypi:pkg>
```
The latest published, signed verdict for a server. Absence of a verdict is not a safety signal.

```
plumbline-trust verify-log
```
Fetches the public transparency log and cryptographically verifies it: the signed tree head,
Merkle inclusion proofs for every entry, and consistency against earlier sizes.

```
plumbline-trust verify-record <entry.json> <proof.json> <sth.json> <pubkey.pem>
```
Verifies one record's inclusion proof against a signed tree head, offline.

## GitHub Action

```yaml
- uses: plumblinesecurity/plumbline-trust-action@v0
  with: { path: ., sarif: plumbline-trust.sarif }
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: plumbline-trust.sarif }
```

## What it does not do

No LLM in v0 (an optional bring-your-own-key description check returns in v0.1). It never runs the
target server; dynamic, runtime verification is Plumbline's reviewed pipeline, not this CLI.

Apache-2.0 licensed. Methodology, rules and the signed dataset are public at
[plumblinesecurity.com](https://plumblinesecurity.com).
