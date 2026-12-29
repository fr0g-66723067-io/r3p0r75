# Minimal clean-room omp generic-agent baseline for the empirical study.
# Base digest pinned; only base OS + python3, curl, openssl, and the stock omp
# binary are present. No Kali/security tooling, workstation ~/.omp config,
# skills, extensions, MCP servers, AGENTS.md, or r3dfr0g binary are installed.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        openssl \
        python3 \
    && rm -rf /var/lib/apt/lists/*

COPY omp /usr/local/bin/omp
COPY omp-models.yml /opt/omp/agent/models.yml
RUN chmod 0755 /usr/local/bin/omp \
    && mkdir -p /work

ENV HOME=/root \
    PI_CODING_AGENT_DIR=/opt/omp/agent
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/omp"]
