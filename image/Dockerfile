# Public plumbline-trust image: the free CLI plus the open-source scanners it drives.
# Published to ghcr.io/plumblinesecurity/plumbline-trust:<version> and used by the GitHub Action.
# It reads target source and never executes it. It contains ONLY the public package
# (packages/plumbline-trust), never the internal pipeline.
FROM python:3.13-slim-bookworm

ARG GRYPE_VERSION OSV_SCANNER_VERSION GITLEAKS_VERSION TRUFFLEHOG_VERSION \
    SEMGREP_VERSION CISCO_MCP_SCANNER_VERSION
ARG TARGETARCH=amd64

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git jq xz-utils unzip && rm -rf /var/lib/apt/lists/*

# Fetch each scanner release and verify it against the project's published checksums.
COPY image/fetch-verified.sh /usr/local/bin/fetch-verified
RUN chmod +x /usr/local/bin/fetch-verified && \
    fetch-verified anchore/grype v${GRYPE_VERSION} grype_${GRYPE_VERSION}_linux_${TARGETARCH}.tar.gz grype_${GRYPE_VERSION}_checksums.txt grype && \
    fetch-verified gitleaks/gitleaks v${GITLEAKS_VERSION} gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz gitleaks_${GITLEAKS_VERSION}_checksums.txt gitleaks && \
    fetch-verified trufflesecurity/trufflehog v${TRUFFLEHOG_VERSION} trufflehog_${TRUFFLEHOG_VERSION}_linux_${TARGETARCH}.tar.gz trufflehog_${TRUFFLEHOG_VERSION}_checksums.txt trufflehog && \
    fetch-verified google/osv-scanner v${OSV_SCANNER_VERSION} osv-scanner_linux_${TARGETARCH} osv-scanner_SHA256SUMS osv-scanner

# Licensing (see the package's rules/POLICY.md):
#  - Semgrep CE engine (LGPL) only, run with plumbline-trust's own rules. Registry rules never fetched.
#  - Cisco mcp-scanner: local (YARA/static) analyzers only; AI Defense API and VirusTotal modes disabled.
ENV SEMGREP_SEND_METRICS=off
# semgrep and mcp-scanner pin conflicting deps, so each gets its own tool venv.
ENV UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin
RUN pip install --no-cache-dir uv && \
    uv tool install --python 3.13 "semgrep==${SEMGREP_VERSION}" && \
    uv tool install --python 3.13 "cisco-ai-mcp-scanner==${CISCO_MCP_SCANNER_VERSION}"

WORKDIR /app
COPY packages/plumbline-trust/ /app/plumbline-trust/
RUN pip install --no-cache-dir /app/plumbline-trust
# The Action sets its own entrypoint (/bin/sh -c "plumbline-trust scan ...").
ENTRYPOINT ["plumbline-trust"]
