#!/usr/bin/env bash
# Bring up the optional PentAGI Graphiti + Neo4j stack for the H2 graph arm.
# The base stack owns pentagi-network; this helper makes sure it exists before
# starting Graphiti, seeds the pinned Neo4j/APOC files, and waits for health.
set -euo pipefail

COMPOSE_DIR=/home/lab/frameworks/pentagi
RUN_DIR=/home/lab/frameworks/pentagi-run
ENV_FILE="$RUN_DIR/.env"
NEO4J_DIR="$RUN_DIR/neo4j"
GRAPHITI_DIR="$RUN_DIR/graphiti"
BASE_URL="https://raw.githubusercontent.com/vxcontrol/pentagi/master"
ACTION="${1:-up}"

compose() {
  sudo -E docker compose \
    --env-file "$ENV_FILE" \
    -f "$COMPOSE_DIR/docker-compose.yml" \
    -f "$COMPOSE_DIR/docker-compose-graphiti.yml" \
    -p pentagi-run "$@"
}

if [ "$ACTION" = "down" ]; then
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  exit 0
fi

if ! sudo docker network inspect pentagi-network >/dev/null 2>&1; then
  sudo docker network create pentagi-network >/dev/null
fi

mkdir -p "$NEO4J_DIR"/{conf,plugins,logs,import,metrics,ssl,backups}
mkdir -p "$GRAPHITI_DIR"
for spec in "conf/neo4j.conf" "conf/apoc.conf" "plugins/apoc-5.26.19-core.jar"; do
  dst="$NEO4J_DIR/$spec"
  if [ ! -s "$dst" ]; then
    if [ -s "$COMPOSE_DIR/examples/neo4j/$spec" ]; then
      cp "$COMPOSE_DIR/examples/neo4j/$spec" "$dst"
    else
      curl -fsSL --retry 5 --retry-delay 3 -o "$dst" "$BASE_URL/examples/neo4j/$spec"
    fi
  fi
done

# The Graphiti openai preset follows the benchmark's local OpenAI-compatible
# endpoint, not an upstream OpenAI model id.
cat > "$GRAPHITI_DIR/openai.yaml" <<'EOF'
provider: openai
MODEL_NAME:
  model: deepseek-v4.1-flash
  temperature: 0.0
  max_tokens: 8192
  json: true
  reasoning:
    effort: low
  verbosity: low
SMALL_MODEL_NAME:
  model: deepseek-v4.1-flash
  temperature: 0.0
  max_tokens: 8192
  json: true
  reasoning:
    effort: low
  verbosity: low
EOF

set -a
# shellcheck disable=SC1091
. /home/lab/clean-campaign/.env
set +a
export OPEN_AI_KEY="${LLM_TOKEN:?LLM_TOKEN missing from clean-campaign/.env}"
export OPEN_AI_SERVER_URL="http://10.99.42.10:19000/v1"
export GRAPHITI_CONFIG_PATH="$GRAPHITI_DIR"
export NEO4J_DIR="$NEO4J_DIR"
export GRAPHITI_CONFIG_DIR="llm_configs"
export GRAPHITI_LLM_CLIENT_TYPE="openai"
export GRAPHITI_SEPARATE_EMBEDDING=true
export EMBEDDING_URL="http://pentagi-embed:11434/v1"
export EMBEDDING_MODEL="nomic-embed-text"
# Graphiti's pydantic Settings requires a non-empty EMBEDDING_KEY when
# SEPARATE_EMBEDDING=true even though the local Ollama endpoint ignores it.
export EMBEDDING_KEY="ollama-local"
export NEO4J_URI="bolt://neo4j:7687"
export NEO4J_USER="neo4j"
export NEO4J_PASSWORD="${NEO4J_PASSWORD:?NEO4J_PASSWORD must be set for graphiti}"
export GRAPHITI_URL="http://graphiti:8000"
export GRAPHITI_ENABLED="true"
# Fit Neo4j + Graphiti beside PentAGI and the local embedding container on the
# 7.8 GiB source VM without tripping the host OOM killer.
export NEO4J_MEMORY=1536m NEO4J_HEAP_INITIAL_SIZE=512m NEO4J_HEAP_MAX_SIZE=768m
export NEO4J_PAGECACHE_SIZE=256m NEO4J_TRANSACTION_MAX=256m NEO4J_SHM_SIZE=256m
export NEO4J_CPUS=1.5 GRAPHITI_MEMORY=1g GRAPHITI_CPUS=1

sudo -E docker network connect pentagi-network pentagi-embed >/dev/null 2>&1 || true
compose up -d neo4j graphiti >/dev/null

for _ in $(seq 1 60); do
  status="$(sudo docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' graphiti 2>/dev/null || true)"
  if [ "$status" = "healthy" ]; then
    exit 0
  fi
  if [ "$status" = "unhealthy" ] || [ "$status" = "exited" ]; then
    echo "Graphiti container is $status" >&2
    sudo docker logs graphiti 2>&1 | tail -40 >&2 || true
    exit 1
  fi
  sleep 3
done
echo "Graphiti did not become healthy within 180s" >&2
sudo docker logs graphiti 2>&1 | tail -40 >&2 || true
exit 1
