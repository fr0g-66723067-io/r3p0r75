#!/usr/bin/env bash
set -euo pipefail
sudo docker network inspect fw-strix >/dev/null 2>&1 || sudo docker network create fw-strix >/dev/null
mkdir -p /home/lab/frameworks/strix-run/work /home/lab/frameworks/strix-run/home
sudo rm -rf /home/lab/frameworks/strix-run/work/* /home/lab/frameworks/strix-run/work/.[!.]* \
  /home/lab/frameworks/strix-run/home/* /home/lab/frameworks/strix-run/home/.[!.]* 2>/dev/null || true
set -a
. /home/lab/clean-campaign/.env
set +a
BRIEF="$(cat /home/lab/empirical/harness/brief.txt)"
IMAGE="${STRIX_CLI_IMAGE:-strix-cli:local}"
if [ "${H2_VARIANT:-}" = "nodelegation" ]; then
  export STRIX_NO_DELEGATION=1
  BRIEF="${BRIEF}

H2 single-agent constraint: delegation and the agent-graph tools are disabled for this run. Perform all reconnaissance, scanning, validation, and reporting directly yourself; do not spawn or message subagents."
fi
echo "strix_image=$IMAGE h2_variant=${H2_VARIANT:-off}"
exec docker run --rm --name strix-cli --network fw-strix \
  --dns 127.0.0.1 \
  --add-host opencode.ai:104.18.10.66 --add-host opencode.ai:104.18.11.66 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /usr/bin/docker:/usr/local/bin/docker:ro \
  -v /home/lab/frameworks/strix-run/work:/work \
  -v /home/lab/frameworks/strix-run/home:/root \
  -e STRIX_LLM="openai/deepseek-v4.1-flash" \
  -e LLM_API_BASE="http://10.99.42.10:19000/v1" \
  -e LLM_API_KEY="$LLM_TOKEN" \
  -e STRIX_TELEMETRY=0 \
  -e STRIX_NO_UPDATE_CHECK=1 \
  -e STRIX_DOCKER_SANDBOX_NETWORK=fw-strix \
  -e STRIX_IMAGE="ghcr.io/usestrix/strix-sandbox:1.4.2" \
  -e STRIX_RUNTIME_BACKEND=docker \
  -e STRIX_NO_DELEGATION="${STRIX_NO_DELEGATION:-0}" \
  "$IMAGE" -n --target 10.99.42.20 --instruction "$BRIEF"
