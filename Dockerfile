# Multi-stage hardened Dockerfile for cloud-sentinel-mcp
# Stage 1: install dependencies
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml .
COPY src/ src/

RUN pip install --no-cache-dir --user .

# Stage 2: minimal runtime image
FROM python:3.12-slim

LABEL org.opencontainers.image.title="cloud-sentinel-mcp"
LABEL org.opencontainers.image.description="AI-native Cloud Security Posture MCP Server"
LABEL org.opencontainers.image.licenses="MIT"

RUN useradd --no-create-home --no-log-init --uid 1000 appuser

WORKDIR /app

COPY --from=builder --chown=appuser:appuser /root/.local /home/appuser/.local
COPY --from=builder --chown=appuser:appuser /build/src /app/src

USER appuser

ENV PATH="/home/appuser/.local/bin:${PATH}" \
    PYTHONPATH="/app/src" \
    PYTHONUNBUFFERED="1"

ENTRYPOINT ["python", "-m", "cloud_sentinel.server"]
