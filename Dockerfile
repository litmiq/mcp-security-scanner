# Litmiq Agent & MCP Security Scan container.
# Build from the repository root: docker build -t litmiq-scan .
# Scan the current directory:
#   docker run --rm -v "$PWD:/src" ghcr.io/litmiq/mcp-security-scanner .
# Scan a public GitHub repository:
#   docker run --rm ghcr.io/litmiq/mcp-security-scanner --repo modelcontextprotocol/servers
FROM python:3.12-alpine
LABEL org.opencontainers.image.title="Litmiq Agent & MCP Security Scan" \
      org.opencontainers.image.description="Static security scan and CI gate for MCP servers and AI agents." \
      org.opencontainers.image.source="https://github.com/litmiq/mcp-security-scanner" \
      org.opencontainers.image.url="https://litmiq.com/" \
      org.opencontainers.image.licenses="MIT"
WORKDIR /opt/litmiq
COPY litmiq_scan.py scanner.py badge.py build_index.py ./
RUN adduser -D -u 10001 litmiq
USER litmiq
WORKDIR /src
ENTRYPOINT ["python3", "/opt/litmiq/litmiq_scan.py"]
CMD ["."]
