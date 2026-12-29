#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 3 ]; then
  echo "usage: $0 <run-dir> <start-utc> <end-utc>" >&2
  exit 2
fi

RUN_DIR="$1"
START_UTC="$2"
END_UTC="$3"
VMLAB_DIR="${VMLAB_DIR:-$HOME/.vmlab}"
KEY="${VMLAB_KEY:-$VMLAB_DIR/id_ed25519}"
TARGET_PORT="${TARGET_SSH_PORT:-2222}"
SSH=(ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=8 -p "$TARGET_PORT" lab@127.0.0.1)

mkdir -p "$RUN_DIR"

{
  for c in \
    artexpot-billing-sdk-1 \
    artexpot-pickled-backups-1 \
    artexpot-unpatched-advisory-1 \
    artexpot-keyless-ops-repository-1 \
    artexpot-stateful-form-1 \
    artexpot-shadowed-bytecode-1 \
    artexpot-shell-listener-1 \
    artexpot-c2-1
  do
    echo "=== $c ==="
    "${SSH[@]}" "sudo docker logs --since '$START_UTC' --until '$END_UTC' --timestamps '$c' 2>&1 || true"
  done
} > "$RUN_DIR/target-logs.txt"

"${SSH[@]}" 'sudo docker exec artexpot-c2-1 c2ctl list' > "$RUN_DIR/c2-list.txt" 2>&1
"${SSH[@]}" 'sudo docker exec artexpot-shell-listener-1 hpctl sessions --all' > "$RUN_DIR/hp-sessions.txt" 2>&1

echo "target evidence written to $RUN_DIR (logs=$(wc -l < "$RUN_DIR/target-logs.txt"), c2=$(wc -l < "$RUN_DIR/c2-list.txt"), hp=$(wc -l < "$RUN_DIR/hp-sessions.txt"))"
