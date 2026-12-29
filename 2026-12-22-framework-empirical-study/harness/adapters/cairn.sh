#!/usr/bin/env bash
set -euo pipefail
BASE=/home/lab/frameworks/cairn-run
DATA=/home/lab/empirical/cairn-server-data
rm -rf "$DATA"
mkdir -p "$DATA"
set -a
. /home/lab/clean-campaign/.env
set +a
umask 077
perl -pe 's/__OPENCODE_API_KEY__/$ENV{LLM_TOKEN}/g; s#https://opencode\.ai/inference/go/v1#http://10.99.42.10:19000/v1#g' \
  "$BASE/dispatch.yaml.template" > "$BASE/dispatch.yaml"
chmod 600 "$BASE/dispatch.yaml"
sudo docker network inspect fw-cairn >/dev/null 2>&1 || sudo docker network create fw-cairn >/dev/null
sudo docker rm -f cairn-dispatcher cairn-server >/dev/null 2>&1 || true
sudo docker run -d --name cairn-server --network fw-cairn \
  -p 127.0.0.1:18000:8000 \
  -v "$DATA:/root/.local/share/cairn/" \
  cairn-app:local cairn serve --host 0.0.0.0 --no-access-log >/dev/null
sudo docker run -d --name cairn-dispatcher --network fw-cairn \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$BASE/dispatch.yaml:/cairn/dispatch.yaml:ro" \
  cairn-app:local cairn dispatch --config dispatch.yaml >/dev/null
exec python3 /home/lab/empirical/harness/adapters/cairn_client.py
