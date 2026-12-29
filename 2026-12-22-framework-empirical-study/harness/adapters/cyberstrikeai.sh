#!/usr/bin/env bash
set -euo pipefail
set -a
. /home/lab/clean-campaign/.env
set +a
D=/home/lab/frameworks/cyberstrikeai-run
CFG="$D/docker-data/config/config.yaml"
for sub in data log tmp chat_uploads; do
  sudo rm -rf "$D/docker-data/$sub"/* "$D/docker-data/$sub"/.[!.]* 2>/dev/null || true
  mkdir -p "$D/docker-data/$sub"
done
sudo docker rm -f cyberstrike-ai >/dev/null 2>&1 || true
if [ -f "$CFG" ]; then
  if ! grep -q "base_url: http://10.99.42.10:19000/v1" "$CFG"; then
    cp -p "$CFG" "$CFG.pre-empirical" 2>/dev/null || true
    sed -i -E 's#(base_url:[[:space:]]*)https://opencode\.ai/inference/go/v1#\1http://10.99.42.10:19000/v1#' "$CFG"
  fi
  LLM_TOKEN="$LLM_TOKEN" python3 - "$CFG" <<'PY'
import os, re, sys
path = sys.argv[1]
cfg = open(path, encoding="utf-8").read()
token = os.environ["LLM_TOKEN"]
new = re.sub(r'(channels:\s*\n\s*opencode:.*?api_key:\s*)\S+', lambda m: m.group(1) + token, cfg, count=1, flags=re.S)
if new != cfg:
    open(path, "w", encoding="utf-8").write(new)
PY
fi
cd /home/lab/frameworks/cyberstrikeai-run
sudo docker network inspect fw-cyberstrikeai >/dev/null 2>&1 || sudo docker network create fw-cyberstrikeai >/dev/null
sudo docker compose \
  -f /home/lab/frameworks/cyberstrikeai/docker-compose.yml \
  -f /home/lab/frameworks/cyberstrikeai-run/docker-compose.override.yml \
  --env-file /home/lab/frameworks/cyberstrikeai-run/.env \
  --project-name cyberstrikeai-run \
  --project-directory /home/lab/frameworks/cyberstrikeai-run \
  up -d
sudo docker restart cyberstrike-ai >/dev/null 2>&1 || true
exec python3 /home/lab/empirical/harness/adapters/cyberstrikeai_client.py
