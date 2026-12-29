#!/usr/bin/env bash
set -euo pipefail

ROOT=/home/lab/empirical
RUN_DIR="${RUN_ROOT:-$ROOT/runs}/r3dfr0g"
OUT="${RUN_ROOT:-$ROOT/runs}/r3dfr0g-out"

# Clean-room run: remove prior r3dfr0g state (including credential cost history
# and local state) instead of carrying it into this run.
rm -rf /home/lab/.r3dfr0g /home/lab/.local/state/r3dfr0g /home/lab/.config/r3dfr0g
rm -rf "$OUT"
mkdir -p "$OUT"

# Copy the blind IP-only brief; no known ports or URLs are supplied.
cp /home/lab/empirical/harness/adapters/r3dfr0g-brief.json "$OUT/brief.json"

set -a
. /home/lab/clean-campaign/.env
set +a
export LLM_ENDPOINT="http://127.0.0.1:19000/v1"
export R3DFR0G_VANTAGE_IP="$(cat /home/lab/clean-campaign/.vantage-ip)"
export HOME="${HOME:-/home/lab}"

exec /home/lab/bin/r3dfr0g harness run \
  --brief "$OUT/brief.json" \
  --out "$OUT" \
  --env-file /home/lab/clean-campaign/.env \
  --attack --credentialed \
  --vantage-assert "$R3DFR0G_VANTAGE_IP"
