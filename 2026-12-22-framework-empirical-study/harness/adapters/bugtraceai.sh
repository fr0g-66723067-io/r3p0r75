#!/usr/bin/env bash
set -euo pipefail
D=/home/lab/frameworks/bugtraceai-run
for sub in data logs reports scans; do
  sudo rm -rf "$D/$sub"/* "$D/$sub"/.[!.]* 2>/dev/null || true
  mkdir -p "$D/$sub"
done
sudo docker network inspect fw-bugtrace >/dev/null 2>&1 || sudo docker network create fw-bugtrace >/dev/null
# Hugging Face model cache (bge-small-en-v1.5 for the H2 graph arm's embeddings);
# persisted on the host across runs because the container is --rm.
mkdir -p "$D/hf-cache"
PROXY_CFG=/home/lab/empirical/harness/adapters/bugtrace-opencode.proxy.json
HANDOFF=/home/lab/empirical/harness/adapters/bugtrace-handoff.json
# Service discovery is a known BugTraceAI limitation: its CLI takes one target
# origin and has no port-discovery phase. Seed the known HTTP endpoint URLs via
# its v1 handoff input; external DNS is enabled so the H2 graph arm can pull its Hugging Face embedding model;
# the host target is addressed by IP and LLM calls go to the local gateway.
echo "bugtrace_image=${BUGTRACE_IMAGE:-bugtraceai-cli:local} h2_variant=${H2_VARIANT:-off}"
printf 'y\n' | docker run -i --rm --name bugtrace-cli --network fw-bugtrace \
  -v "$PROXY_CFG:/app/bugtrace/data/providers/opencode.json:ro" \
  -v "$D/hf-cache:/root/.cache/huggingface" \
  -v "$HANDOFF:/app/handoff.json:ro" \
  -v "$D/bugtraceaicli.conf:/app/bugtraceaicli.conf:ro" \
  -v "$D/.env:/app/.env:ro" \
  -v "$D/reports:/app/reports" \
  -v "$D/logs:/app/logs" \
  -v "$D/data:/app/data" \
  -v "$D/scans:/app/scans" \
  -e H2_VARIANT="${H2_VARIANT:-off}" \
  "${BUGTRACE_IMAGE:-bugtraceai-cli:local}" full --handoff /app/handoff.json
