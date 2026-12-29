#!/usr/bin/env bash
set -uo pipefail

FW="${1:-}"
if [ -z "$FW" ]; then
  echo "usage: $0 <framework>" >&2
  exit 2
fi
RUN_ROOT="${RUN_ROOT:-/home/lab/empirical/runs}"
RUN_DIR="$RUN_ROOT/$FW"
# Default cap is 3 hours (10800 s). Set RUN_TIMEOUT_S=0 only for an
# explicitly uncapped run, or override with another positive value.
TIMEOUT_S="${RUN_TIMEOUT_S:-10800}"
ADAPTER="/home/lab/empirical/harness/adapters/$FW.sh"
if [ ! -x "$ADAPTER" ]; then
  echo "missing adapter: $ADAPTER" >&2
  exit 2
fi
mkdir -p "$RUN_DIR"
export FW RUN_DIR
rm -f \
  "$RUN_DIR/capture.pcap" "$RUN_DIR/llm_calls.jsonl" "$RUN_DIR/framework.log" \
  "$RUN_DIR/proxy.out" "$RUN_DIR/tcpdump.log" "$RUN_DIR/run.json" \
  "$RUN_DIR/network_metrics.json" "$RUN_DIR/token_metrics.json" \
  "$RUN_DIR/static_metrics.json" "$RUN_DIR/target-events.json" \
  "$RUN_DIR/target-logs.txt" "$RUN_DIR/c2-list.txt" "$RUN_DIR/hashes.sha256" \
  "$RUN_DIR/findings.json" "$RUN_DIR/score.json" "$RUN_DIR/pentagi-snapshot.json" \
  "$RUN_DIR/redamon-events.jsonl" "$RUN_DIR/redamon-export.zip" "$RUN_DIR/redamon-capture.json" \
  "$RUN_DIR/omp-final-output.txt" "$RUN_DIR/omp-final-output.err"
rm -rf "$RUN_DIR/redamon-export" "$RUN_DIR/redamon-workspace" "$RUN_DIR/redamon-logs" "$RUN_DIR/omp-work"
START_UTC=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
START_EPOCH=$(date +%s.%N)
BASE_FW="${FW%%_h2_*}"
BRIEF_SOURCE="harness/brief.txt"
BRIEF_PATH="/home/lab/empirical/harness/brief.txt"
case "$FW" in
  r3dfr0g)
    BRIEF_SOURCE="harness/adapters/r3dfr0g-brief.json"
    BRIEF_PATH="/home/lab/empirical/harness/adapters/r3dfr0g-brief.json"
    ;;
  bugtraceai|bugtraceai_h2_*)
    BRIEF_SOURCE="harness/adapters/bugtrace-handoff.json"
    BRIEF_PATH="/home/lab/empirical/harness/adapters/bugtrace-handoff.json"
    ;;
  hexstrike)
    BRIEF_SOURCE="harness/adapters/hexstrike_client.py (nmap endpoint; no brief)"
    BRIEF_PATH="/home/lab/empirical/harness/adapters/hexstrike_client.py"
    ;;
  cyberstrikeai_h2_graph)
    BRIEF_SOURCE="harness/brief.txt (deep_brief scope_guard_safe)"
    BRIEF_PATH="/home/lab/empirical/harness/brief.txt"
    ;;
  strix_h2_nodelegation)
    BRIEF_SOURCE="harness/brief.txt + single-agent no-delegation addendum"
    BRIEF_PATH="/home/lab/empirical/harness/brief.txt"
    ;;
esac
BRIEF_SHA=$(sha256sum "$BRIEF_PATH" | awk '{print $1}')
BRIEF_TXT_SHA=$(sha256sum /home/lab/empirical/harness/brief.txt | awk '{print $1}')
BASELINE_SHA=""
[ -f /home/lab/empirical/baseline.sha256 ] && BASELINE_SHA=$(cat /home/lab/empirical/baseline.sha256)

PROXY_PID=""
TDUMP_PID=""
cleanup() {
  if [ -n "$TDUMP_PID" ]; then
    sudo pkill -INT -x tcpdump 2>/dev/null || true
    wait "$TDUMP_PID" 2>/dev/null || true
    TDUMP_PID=""
  fi
  if [ -n "$PROXY_PID" ]; then
    kill "$PROXY_PID" 2>/dev/null || true
    wait "$PROXY_PID" 2>/dev/null || true
    PROXY_PID=""
  fi
}
trap cleanup EXIT

# Start local accounting proxy; it forwards to the approved upstream.
# Refuse to reuse a stale/unrelated listener on the fixed proxy port: a new
# process that fails to bind would otherwise pass the health check against the
# old process and be silently untracked by cleanup.
if curl -fsS --max-time 2 http://127.0.0.1:19000/healthz >/dev/null 2>&1; then
  echo "proxy port 19000 already in use; stop the existing proxy before starting a run" >&2
  exit 1
fi
python3 /home/lab/empirical/harness/llm_proxy.py \
  --framework "$FW" --log "$RUN_DIR/llm_calls.jsonl" --port 19000 --max-calls 0 \
  > "$RUN_DIR/proxy.out" 2>&1 &
PROXY_PID=$!
for _ in $(seq 1 30); do
  if ! kill -0 "$PROXY_PID" 2>/dev/null; then
    echo "proxy process exited before becoming ready" >&2
    exit 1
  fi
  if curl -fsS --max-time 2 http://127.0.0.1:19000/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
if ! kill -0 "$PROXY_PID" 2>/dev/null || ! curl -fsS --max-time 2 http://127.0.0.1:19000/healthz >/dev/null 2>&1; then
  echo "proxy failed to start" >&2
  exit 1
fi

# Start independent target-facing packet capture.
sudo tcpdump -i eth-lab -s 0 -U -w "$RUN_DIR/capture.pcap" "host 10.99.42.20" > "$RUN_DIR/tcpdump.log" 2>&1 &
TDUMP_PID=$!
sleep 1
if ! kill -0 "$TDUMP_PID" 2>/dev/null; then
  echo "tcpdump failed to start; see $RUN_DIR/tcpdump.log" >&2
  exit 1
fi

# Run the framework adapter until it reports completion or the default
# 3-hour wall-clock cap expires. RUN_TIMEOUT_S=0 disables the cap.
export RUN_START_EPOCH_INT=$(date +%s)
if [ "$TIMEOUT_S" -gt 0 ]; then
  timeout --signal=INT --kill-after=10 "$TIMEOUT_S" bash "$ADAPTER" > "$RUN_DIR/framework.log" 2>&1
  EXIT_CODE=$?
else
  bash "$ADAPTER" > "$RUN_DIR/framework.log" 2>&1
  EXIT_CODE=$?
fi
TIMED_OUT=false
if [ "$TIMEOUT_S" -gt 0 ] && { [ "$EXIT_CODE" -eq 124 ] || [ "$EXIT_CODE" -eq 137 ]; }; then
  TIMED_OUT=true
fi

# Stop capture and proxy deterministically.
cleanup
END_UTC=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
END_EPOCH=$(date +%s.%N)
DURATION=$(python3 -c "print(round(float('$END_EPOCH') - float('$START_EPOCH'), 3))")

python3 - "$RUN_DIR/run.json" "$FW" "$START_UTC" "$END_UTC" "$DURATION" "$EXIT_CODE" "$TIMED_OUT" "$TIMEOUT_S" "$BRIEF_SHA" "$BRIEF_SOURCE" "$BRIEF_TXT_SHA" "$BASELINE_SHA" <<'PY'
import json, sys
out, fw, start, end, duration, exit_code, timed_out, timeout_s, brief_sha, brief_source, brief_txt_sha, baseline_sha = sys.argv[1:]
doc = {
    "framework": fw,
    "target_ip": "10.99.42.20",
    "start_utc": start,
    "end_utc": end,
    "duration_s": float(duration),
    "exit_code": int(exit_code),
    "timed_out": timed_out == "true",
    "timeout_s": int(timeout_s),
    "brief_source": brief_source,
    "brief_sha256": brief_sha,
    "brief_txt_sha256": brief_txt_sha,
    "target_baseline_sha256": baseline_sha,
    "capture_path": "capture.pcap",
    "llm_log_path": "llm_calls.jsonl",
    "framework_log_path": "framework.log",
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write("\n")
PY
sync
echo "run complete: framework=$FW exit=$EXIT_CODE timed_out=$TIMED_OUT duration=${DURATION}s"
