#!/usr/bin/env bash
# Capture framework-specific runtime artifacts after run_one.sh finishes and
# before the next adapter resets framework state. Runs on the source VM.
set -euo pipefail

SLUG="${1:?usage: capture_after_run.sh <framework>}"
FW="${SLUG%%_h2_*}"
ROOT="${RUN_ROOT:-/home/lab/empirical/samples}"
RUN_DIR="$ROOT/$SLUG"
OUT_DIR="$ROOT/$FW-out"
mkdir -p "$RUN_DIR"

case "$FW" in
  strix)
    if [ -d /home/lab/frameworks/strix-run/work/strix_runs ]; then
      rm -rf "$RUN_DIR/strix_runs"
      sudo cp -a /home/lab/frameworks/strix-run/work/strix_runs "$RUN_DIR/strix_runs"
      sudo chown -R lab:lab "$RUN_DIR/strix_runs"
    fi
    ;;
  bugtraceai)
    if [ -d /home/lab/frameworks/bugtraceai-run/reports ]; then
      rm -rf "$RUN_DIR/bugtrace-reports"
      sudo cp -a /home/lab/frameworks/bugtraceai-run/reports "$RUN_DIR/bugtrace-reports"
      sudo chown -R lab:lab "$RUN_DIR/bugtrace-reports"
    fi
    ;;
  cyberstrikeai)
    if [ -d /home/lab/frameworks/cyberstrikeai-run/docker-data ]; then
      rm -rf "$RUN_DIR/cyberstrike-data"
      sudo cp -a /home/lab/frameworks/cyberstrikeai-run/docker-data "$RUN_DIR/cyberstrike-data"
      sudo chown -R lab:lab "$RUN_DIR/cyberstrike-data"
      for cfg in "$RUN_DIR/cyberstrike-data/config/config.yaml" "$RUN_DIR/cyberstrike-data/config/config.yaml.pre-empirical"; do
        if [ -f "$cfg" ]; then
          sed -i -E 's#^([[:space:]]*[A-Za-z0-9_]*api_key:[[:space:]]*).*#\1"<redacted>"#' "$cfg"
        fi
      done
    fi
    ;;
  cairn)
    if [ -f /home/lab/empirical/cairn-server-data/cairn.db ]; then
      mkdir -p "$RUN_DIR/cairn-server-data"
      python3 - "$RUN_DIR/cairn-server-data/cairn.db" <<'PY'
import sqlite3, sys
src = sqlite3.connect("/home/lab/empirical/cairn-server-data/cairn.db")
dst = sqlite3.connect(sys.argv[1])
with dst:
    src.backup(dst)
dst.close()
src.close()
PY
    fi
    ;;
  r3dfr0g)
    if [ -d "$OUT_DIR" ]; then
      rm -rf "$RUN_DIR/harness"
      cp -a "$OUT_DIR" "$RUN_DIR/harness"
      if [ -f "$OUT_DIR/brief.json" ]; then
        cp -a "$OUT_DIR/brief.json" "$RUN_DIR/brief.json"
      fi
    fi
    ;;
  pentagi)
    # The stack stays up after run_one.sh exits/times out. Refresh the live flow
    # snapshot now so late agent/tool outputs and findings are persisted before
    # the next adapter tears the compose stack down.
    python3 /home/lab/empirical/harness/adapters/pentagi_snapshot.py \
      --out "$RUN_DIR/pentagi-snapshot.json" || true
    if sudo docker inspect graphiti >/dev/null 2>&1; then
      sudo docker logs --tail 3000 graphiti > "$RUN_DIR/graphiti.log" 2>&1 || true
      sudo docker inspect -f '{{json .State.Health.Status}}' graphiti > "$RUN_DIR/graphiti-health.json" 2>&1 || true
    fi
    ;;
  redamon)
    python3 /home/lab/empirical/harness/adapters/redamon_capture.py "$RUN_DIR" || true
    if [ -d /home/lab/frameworks/redamon/agentic/agent-workspace ]; then
      rm -rf "$RUN_DIR/redamon-workspace"
      sudo cp -a /home/lab/frameworks/redamon/agentic/agent-workspace "$RUN_DIR/redamon-workspace"
      sudo chown -R lab:lab "$RUN_DIR/redamon-workspace"
    fi
    if [ -d /home/lab/frameworks/redamon/logs ]; then
      rm -rf "$RUN_DIR/redamon-logs"
      sudo cp -a /home/lab/frameworks/redamon/logs "$RUN_DIR/redamon-logs"
      sudo chown -R lab:lab "$RUN_DIR/redamon-logs"
    fi
    ;;
  omp)
    if [ -d /home/lab/frameworks/omp-run/work ]; then
      rm -rf "$RUN_DIR/omp-work"
      sudo cp -a /home/lab/frameworks/omp-run/work "$RUN_DIR/omp-work"
      sudo chown -R lab:lab "$RUN_DIR/omp-work"
    fi
    for f in omp-final-output.txt omp-final-output.err; do
      if [ -f "/home/lab/frameworks/omp-run/$f" ]; then
        cp -a "/home/lab/frameworks/omp-run/$f" "$RUN_DIR/$f"
      fi
    done
    ;;
  hexstrike|artex)
    ;;
  *)
    echo "unknown framework: $FW" >&2
    exit 2
    ;;
esac
