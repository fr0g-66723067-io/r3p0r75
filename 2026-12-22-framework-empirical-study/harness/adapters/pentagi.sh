#!/usr/bin/env bash
set -euo pipefail
cd /home/lab/frameworks/pentagi
export PENTAGI_OUT_DIR="${RUN_DIR:-${RUN_ROOT:-/home/lab/empirical/runs}/pentagi}"
# OpenCode's chat gateway has no /embeddings route; use a local Ollama embedding
# model so PentAGI's memory/knowledge path works without changing PentAGI source.
sudo docker network inspect fw-pentagi >/dev/null 2>&1 || sudo docker network create fw-pentagi >/dev/null
EMBED_CONTAINER=pentagi-embed
if sudo docker container inspect "$EMBED_CONTAINER" >/dev/null 2>&1; then
  sudo docker start "$EMBED_CONTAINER" >/dev/null
else
  sudo docker run -d --name "$EMBED_CONTAINER" --network fw-pentagi \
    -p 127.0.0.1:11434:11434 \
    -v pentagi-embed-data:/root/.ollama \
    -v /home/lab/ollama-models:/models:ro \
    ollama/ollama >/dev/null
fi
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
if ! sudo docker exec "$EMBED_CONTAINER" ollama list | grep -q '^nomic-embed-text'; then
  sudo docker exec "$EMBED_CONTAINER" ollama create nomic-embed-text -f /models/Modelfile >/dev/null
fi
export LLM_SERVER_URL="http://10.99.42.10:19000/v1"
export EMBEDDING_PROVIDER="ollama"
export EMBEDDING_URL="http://pentagi-embed:11434"
export EMBEDDING_KEY=""
export EMBEDDING_MODEL="nomic-embed-text"
export DOCKER_DEFAULT_IMAGE_FOR_PENTEST="pentagi-pentest:local"
export DOCKER_DEFAULT_IMAGE_FOR_TEST="pentagi-pentest:local"
export DOCKER_IMAGE_SELECTION_MODE="fixed"
export DOCKER_ALLOWED_IMAGES="pentagi-pentest:local"
if ! sudo docker image inspect pentagi-pentest:local >/dev/null 2>&1; then
  sudo docker build -t pentagi-pentest:local -f /home/lab/empirical/harness/adapters/pentagi-pentest.Dockerfile /home/lab/pentagi-image >/dev/null
fi
# PentAGI creates unlabeled terminal sandbox containers/volumes that
# `compose -p pentagi-run down -v` leaves behind; clear them before starting a
# clean run or the new sandbox mounts the previous run's workspace state.
for _c in $(sudo docker ps -a --format '{{.Names}}' | grep -E '^pentagi-terminal(-[0-9]+)?$' || true); do
  sudo docker rm -f "$_c" >/dev/null 2>&1 || true
done
for _v in $(sudo docker volume ls --format '{{.Name}}' | grep -E '^pentagi-terminal-[0-9]+-data$' || true); do
  sudo docker volume rm "$_v" >/dev/null 2>&1 || true
done
if [ "${H2_VARIANT:-}" = "graphiti" ]; then
  bash /home/lab/empirical/harness/adapters/pentagi_graphiti_setup.sh down || true
fi
sudo -E docker compose --env-file /home/lab/frameworks/pentagi-run/.env -p pentagi-run down -v >/dev/null 2>&1 || true
if [ "${H2_VARIANT:-}" = "graphiti" ]; then
  bash /home/lab/empirical/harness/adapters/pentagi_graphiti_setup.sh up
  export GRAPHITI_ENABLED=true
  export GRAPHITI_URL="http://graphiti:8000"
  export GRAPHITI_TIMEOUT=30
  export NEO4J_URI="bolt://neo4j:7687"
  export NEO4J_USER="neo4j"
  export NEO4J_PASSWORD="${NEO4J_PASSWORD:?NEO4J_PASSWORD must be set for graphiti}"
fi
sudo -E docker compose --env-file /home/lab/frameworks/pentagi-run/.env -p pentagi-run up -d --force-recreate pentagi pgvector
sudo docker network connect fw-pentagi pentagi 2>/dev/null || true
exec python3 /home/lab/empirical/harness/adapters/pentagi_client.py
