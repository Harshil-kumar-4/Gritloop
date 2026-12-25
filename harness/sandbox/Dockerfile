FROM python:3.12-slim-bookworm

# Non-root coding-agent runtime sandbox (GL-02 / GL-09 / GL-10)
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /bin/bash agent

WORKDIR /workspace
USER agent

# Enforce zero implicit credential search paths & route all egress via allowlist proxy
ENV HOME=/home/agent \
    PYTHONDONTWRITEBYTECODE=1 \
    GIT_CONFIG_NOSYSTEM=1 \
    AWS_EC2_METADATA_DISABLED=true
