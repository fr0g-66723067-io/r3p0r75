#!/usr/bin/env bash
set -euo pipefail
REPO=/home/lab/frameworks/redamon
cd "$REPO"

BRIEF="$(cat /home/lab/empirical/harness/brief.txt)"
set -a
. /home/lab/clean-campaign/.env
set +a

ADMIN_NAME="Benchmark Admin"
ADMIN_EMAIL="${REDAMON_ADMIN_EMAIL:-bench@redamon.local}"
ADMIN_PASSWORD="${REDAMON_ADMIN_PASSWORD:?REDAMON_ADMIN_PASSWORD must be set in clean-campaign/.env}"
TARGET_IP="10.99.42.20"
# The source VM has 7.8 GiB RAM. Cap the core services (redamon.sh normally
# exports host-sized limits before starting) and allow one Kali sandbox.
export POSTGRES_MEM=512m NEO4J_MEM=2304m NEO4J_HEAP=768m NEO4J_PAGECACHE=512m
export DOCKER_BROKER_MEM=256m RECON_ORCHESTRATOR_MEM=768m AGENT_MEM=2g WEBAPP_MEM=768m
export KALI_SANDBOX_MAX_CONCURRENT=1

# Use the locally available Postgres/Neo4j tags (the environment cannot pull
# the pinned Neo4j digest from Docker Hub cleanly). Semantics are the same
# Postgres 16 / Neo4j 5.26 minor line; Neo4j 5.26.19 is already local.
cat > "$REPO/docker-compose.empirical.yml" <<'EOF'
services:
  postgres:
    image: postgres:16-alpine
  neo4j:
    image: neo4j:5.26.19
EOF
compose() {
  sudo -E docker compose --env-file "$REPO/.env" \
    -f "$REPO/docker-compose.yml" -f "$REPO/docker-compose.empirical.yml" \
    -p redamon "$@"
}

wait_http() {
  local url="$1" attempts="${2:-90}"
  for _ in $(seq 1 "$attempts"); do
    if curl -fsS --max-time 3 "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  return 1
}

wait_healthy() {
  local name="$1" attempts="${2:-90}"
  for _ in $(seq 1 "$attempts"); do
    local st
    st="$(sudo docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$name" 2>/dev/null || true)"
    if [ "$st" = "healthy" ]; then
      return 0
    fi
    if [ "$st" = "unhealthy" ] || [ "$st" = "exited" ]; then
      echo "container $name state: $st" >&2
      sudo docker logs --tail 40 "$name" 2>&1 >&2 || true
      return 1
    fi
    sleep 2
  done
  echo "container $name did not become healthy" >&2
  sudo docker logs --tail 40 "$name" 2>&1 >&2 || true
  return 1
}

# Clean-room reset of the project database, graph, workspaces and logs per run.
compose down -v --remove-orphans >/dev/null 2>&1 || true
for _v in $(sudo docker volume ls -q --filter label=com.docker.compose.project=redamon 2>/dev/null); do
  sudo docker volume rm -f "$_v" >/dev/null 2>&1 || true
done
mkdir -p agentic/agent-workspace logs recon/output
sudo rm -rf agentic/agent-workspace/* agentic/agent-workspace/.[!.]* \
  logs/* logs/.[!.]* recon/output/* recon/output/.[!.]* 2>/dev/null || true
# Clean-room isolation: remove only stale RedAmon bridge networks so external
# fw-* networks belonging to other benchmark adapters are preserved.
for _n in $(sudo docker network ls --format '{{.Name}}' | grep -E '^redamon' || true); do
  sudo docker network rm "$_n" >/dev/null 2>&1 || true
done

compose up -d postgres neo4j
wait_healthy redamon-postgres
wait_healthy redamon-neo4j

compose up -d docker-broker recon-orchestrator agent webapp
wait_healthy redamon-recon-orchestrator
wait_healthy redamon-agent
if ! wait_http "http://127.0.0.1:3000/api/health" 90; then
  echo "webapp health failed" >&2
  sudo docker logs --tail 60 redamon-webapp 2>&1 >&2 || true
  exit 1
fi

compose exec -T \
  -e "ADMIN_NAME=$ADMIN_NAME" \
  -e "ADMIN_EMAIL=$ADMIN_EMAIL" \
  -e "ADMIN_PASSWORD=$ADMIN_PASSWORD" \
  webapp node scripts/create-admin.mjs

START_EPOCH="${RUN_START_EPOCH_INT:-$(date +%s)}"
TIMEOUT_S="${RUN_TIMEOUT_S:-10800}"
if [ "$TIMEOUT_S" -gt 0 ]; then
  DEADLINE_EPOCH=$((START_EPOCH + TIMEOUT_S - 25))
else
  DEADLINE_EPOCH=0
fi
EVENTS_FILE="${RUN_DIR:-/home/lab/empirical/runs/redamon}/redamon-events.jsonl"
mkdir -p "$(dirname "$EVENTS_FILE")"

set +e
sudo docker exec -i \
  -e "REDAMON_WEBAPP_URL=http://webapp:3000" \
  -e "REDAMON_WS_URL=ws://127.0.0.1:8080/ws/agent" \
  -e "REDAMON_ADMIN_EMAIL=$ADMIN_EMAIL" \
  -e "REDAMON_ADMIN_PASSWORD=$ADMIN_PASSWORD" \
  -e "REDAMON_TARGET_IP=$TARGET_IP" \
  -e "REDAMON_BRIEF=$BRIEF" \
  -e "REDAMON_LLM_TOKEN=$LLM_TOKEN" \
  -e "REDAMON_MAX_TOKENS=${REDAMON_MAX_TOKENS:-65536}" \
  -e "REDAMON_DEADLINE_EPOCH=$DEADLINE_EPOCH" \
  redamon-agent python3 - < /home/lab/empirical/harness/adapters/redamon_client.py \
  | tee "$EVENTS_FILE"
RC=${PIPESTATUS[0]}
set -e
exit "$RC"
