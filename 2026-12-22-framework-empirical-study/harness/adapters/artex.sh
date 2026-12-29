#!/usr/bin/env bash
set -euo pipefail

BASE=/home/lab/ARTEX
RUN_ROOT="${RUN_ROOT:-/home/lab/empirical/runs}"
RUN_DIR="$RUN_ROOT/artex"

if ! sudo docker image inspect artex-worker:local >/dev/null 2>&1; then
  echo "missing required image: artex-worker:local" >&2
  exit 1
fi

# Clean-room reset: remove the prior Artex compose stack, its Postgres volume,
# task data and key material, then start a fresh stack. The compiled images are
# preserved; only per-run state is discarded.
sudo docker compose \
  --project-name artex \
  --project-directory "$BASE" \
  --env-file "$BASE/.env" \
  -f "$BASE/docker-compose.yml" \
  down -v --remove-orphans >/dev/null 2>&1 || true

# Remove any leftover per-task worker/egress containers or networks from a
# previous interrupted run.
for c in $(sudo docker ps -a --format '{{.Names}}' | grep -E '^artex-(worker|egress)-' || true); do
  sudo docker rm -f "$c" >/dev/null 2>&1 || true
done
for n in $(sudo docker network ls --format '{{.Name}}' | grep '^artex-task-' || true); do
  sudo docker network rm "$n" >/dev/null 2>&1 || true
done

sudo rm -rf "$BASE/data" "$BASE/keys"
sudo mkdir -p "$BASE/data" "$BASE/keys"
sudo chmod 755 "$BASE/data"

sudo docker compose \
  --project-name artex \
  --project-directory "$BASE" \
  --env-file "$BASE/.env" \
  -f "$BASE/docker-compose.yml" \
  up -d --no-build

mkdir -p "$RUN_DIR"
set -a
. /home/lab/clean-campaign/.env
set +a
export LLM_TOKEN
exec python3 /home/lab/empirical/harness/adapters/artex_client.py
