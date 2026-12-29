#!/usr/bin/env bash
# Recover Artex findings/task rows from the artex_pgdata volume after a run
# timed out before the adapter could call save_artifacts. Runs on the host.
set -euo pipefail

SAMPLE="${1:?usage: recover_artex_findings.sh <sample-0X>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/samples/$SAMPLE/artex"
VMLAB_DIR="${VMLAB_DIR:-$HOME/.vmlab}"
KEY="${VMLAB_KEY:-$VMLAB_DIR/id_ed25519}"
SSH=(ssh -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=8 -p 2221 lab@127.0.0.1)
mkdir -p "$OUT"

"${SSH[@]}" 'sudo docker rm -f artex-recover >/dev/null 2>&1 || true
sudo docker run -d --name artex-recover -v artex_pgdata:/var/lib/postgresql/data postgres:16-alpine >/dev/null 2>&1 || sudo docker start artex-recover >/dev/null
for _ in $(seq 1 30); do sudo docker exec artex-recover pg_isready >/dev/null 2>&1 && break; sleep 1; done'

"${SSH[@]}" 'sudo docker exec artex-recover psql -U artex -d artex -Atc "select json_agg(row_to_json(f)) from (select * from findings where task_id=1 order by id) f"' > "$OUT/artex-findings.json"
"${SSH[@]}" 'sudo docker exec artex-recover psql -U artex -d artex -Atc "select json_agg(row_to_json(t)) from (select * from tasks where id=1) t"' > "$OUT/artex-task.json"
"${SSH[@]}" 'sudo docker rm -f artex-recover >/dev/null 2>&1 || true'

python3 -m json.tool "$OUT/artex-findings.json" >/dev/null
python3 "$ROOT/harness/normalize_samples.py" --samples "$SAMPLE"
