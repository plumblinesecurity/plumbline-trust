# Connector image for the Docker MCP Catalog.
# Publishes the Plumbline MCP Trust connector as a stdio MCP server.
FROM python:3.12-slim
RUN pip install --no-cache-dir plumbline-trust-connector
ENV PLUMBLINE_TRUST_INDEX_URL=https://plumblinesecurity.com/data/index.json
ENTRYPOINT ["plumbline-trust-connector"]
