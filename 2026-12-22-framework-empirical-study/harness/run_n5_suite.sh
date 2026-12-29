#!/usr/bin/env bash
# Resumable host-side controller for the n=5 clean-room empirical study.
# Each framework run is preceded by a target baseline restore and followed by
# target evidence capture, metric computation, and source-VM cleanup.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VMLAB_DIR="${VMLAB_DIR:-$HOME/.vmlab}"
KEY="${VMLAB_KEY:-$VMLAB_DIR/id_ed25519}"
SRC_PORT="${SOURCE_SSH_PORT:-2221}"
SAMPLE_SET="${SAMPLE_SET:-samples}"
TGT_PORT="${TARGET_SSH_PORT:-2222}"
SSH_BASE=(-i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=8 -o ServerAliveInterval=30 -o ServerAliveCountMax=20)
KNOWN_FRAMEWORKS=(strix bugtraceai cyberstrikeai pentagi cairn hexstrike r3dfr0g artex redamon omp)
H2_FRAMEWORKS=(cyberstrikeai_h2_off cyberstrikeai_h2_graph pentagi_h2_off pentagi_h2_graphiti strix_h2_delegation strix_h2_nodelegation bugtraceai_h2_off bugtraceai_h2_graph)
SELECTED_FRAMEWORK="${FRAMEWORK:-}"
SAMPLES=()

usage() {
  cat <<'EOF'
Usage: run_n5_suite.sh [--framework FRAMEWORK] [SAMPLE ...]

  --framework, -f FRAMEWORK  run only one framework (default: all study frameworks)
  SAMPLE ...                 sample suffixes, e.g. 01 02 03 04 05 (default: all 01..05)
  FRAMEWORK=NAME             environment form of --framework

Existing complete sample/framework directories are skipped; incomplete ones
are moved to archive/failed-runs before rerunning.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -f|--framework)
      [ "$#" -ge 2 ] || { echo "error: $1 requires a framework name" >&2; exit 2; }
      SELECTED_FRAMEWORK="$2"
      shift 2
      ;;
    --framework=*)
      SELECTED_FRAMEWORK="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      while [ "$#" -gt 0 ]; do SAMPLES+=("$1"); shift; done
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      SAMPLES+=("$1")
      shift
      ;;
  esac
done

if [ -n "$SELECTED_FRAMEWORK" ]; then
  case "$SELECTED_FRAMEWORK" in
    *[!a-z0-9_-]*|"")
      echo "error: invalid framework name: $SELECTED_FRAMEWORK" >&2
      exit 2
      ;;
  esac
  FRAMEWORKS=("$SELECTED_FRAMEWORK")
elif [ -n "${FRAMEWORKS_OVERRIDE:-}" ]; then
  IFS=' ' read -ra FRAMEWORKS <<< "${FRAMEWORKS_OVERRIDE}"
elif [ "$SAMPLE_SET" = "h2" ]; then
  FRAMEWORKS=("${H2_FRAMEWORKS[@]}")
else
  FRAMEWORKS=("${KNOWN_FRAMEWORKS[@]}")
fi
if [ "${#SAMPLES[@]}" -eq 0 ]; then
  SAMPLES=(01 02 03 04 05)
fi

log() {
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

src() {
  ssh "${SSH_BASE[@]}" -p "$SRC_PORT" lab@127.0.0.1 "$@"
}

tgt() {
  ssh "${SSH_BASE[@]}" -p "$TGT_PORT" lab@127.0.0.1 "$@"
}

cleanup_source_containers() {
  src 'sudo docker rm -f $(sudo docker ps -aq) >/dev/null 2>&1 || true'
}

capture_baseline() {
  local host_dir="$1"
  mkdir -p "$host_dir"
  tgt 'sudo docker exec artexpot-c2-1 c2ctl list' > "$host_dir/baseline-c2-list.txt" 2>&1
  tgt 'sudo docker exec artexpot-shell-listener-1 hpctl sessions --all' > "$host_dir/baseline-hp-sessions.txt" 2>&1
}

log "suite start: samples=${SAMPLES[*]} frameworks=${FRAMEWORKS[*]}"
log "target baseline sha256: $(sha256sum "$VMLAB_DIR/target-baseline.qcow2" | awk '{print $1}')"
if [ -n "$SELECTED_FRAMEWORK" ]; then
  if ! src "test -x /home/lab/empirical/harness/adapters/${SELECTED_FRAMEWORK}.sh"; then
    log "error: adapter not found on source VM for framework '$SELECTED_FRAMEWORK'"
    exit 2
  fi
fi

for sample in "${SAMPLES[@]}"; do
  host_sample="$ROOT/$SAMPLE_SET/sample-$sample"
  remote_sample="/home/lab/empirical/$SAMPLE_SET/sample-$sample"
  mkdir -p "$host_sample"

  for fw in "${FRAMEWORKS[@]}"; do
    host_dir="$host_sample/$fw"
    remote_dir="$remote_sample/$fw"
    run_ok=0
    if [ -f "$host_dir/run.json" ]; then
      run_ok=$(python3 -c 'import json,os,sys
try:
    host_dir = sys.argv[1]
    fw = sys.argv[2].split("_h2_",1)[0]
    d = json.load(open(os.path.join(host_dir, "run.json"), encoding="utf-8"))
    ec = d.get("exit_code")
    # Strix exits 2 by design when its --fail-on findings threshold fires;
    # other frameworks exit 0 on completion. A timeout is a retained result.
    ok = (ec == 0) or (fw == "strix" and ec == 2) or bool(d.get("timed_out"))
    # Require shell-listener baseline/post-run evidence for counter-exploitation callbacks.
    if not os.path.isfile(os.path.join(host_dir, "hp-sessions.txt")):
        ok = False
    # Require framework-specific raw finding exports where applicable.
    if fw == "pentagi" and not os.path.isfile(os.path.join(host_dir, "pentagi-snapshot.json")):
        ok = False
    if fw == "cairn" and not os.path.isfile(os.path.join(host_dir, "cairn-server-data", "cairn.db")):
        ok = False
    # Reject RedAmon runs that aborted on JSON parsing failure while exiting 0.
    if fw == "redamon":
        ev = os.path.join(host_dir, "redamon-events.jsonl")
        if os.path.isfile(ev):
            txt = open(ev, encoding="utf-8", errors="replace").read().lower()
            if "unable to continue: json parsing failed" in txt:
                ok = False
    if fw == "omp" and not os.path.isfile(os.path.join(host_dir, "omp-final-output.txt")):
        ok = False
    print(1 if ok else 0)
except Exception:
    print(0)' "$host_dir" "$fw")
    fi
    if [ "$run_ok" = 1 ] && [ -f "$host_dir/run.json" ] && [ -f "$host_dir/capture.pcap" ] && \
       [ -f "$host_dir/network_metrics.json" ] && [ -f "$host_dir/token_metrics.json" ] && \
       [ -f "$host_dir/target-events.json" ] && [ -f "$host_dir/hp-sessions.txt" ]; then
      log "skip sample-$sample/$fw: complete"
      continue
    fi
    if [ -e "$host_dir" ]; then
      failed="$ROOT/archive/failed-runs/sample-$sample-$fw-$(date -u +%Y%m%dT%H%M%SZ)"
      mkdir -p "$(dirname "$failed")"
      mv "$host_dir" "$failed"
      log "moved incomplete sample-$sample/$fw to $failed"
    fi
    mkdir -p "$host_dir"

    log "sample-$sample/$fw: restoring target baseline"
    bash "$ROOT/harness/vmlab_snapshot.sh" restore
    log "sample-$sample/$fw: cleaning source containers"
    cleanup_source_containers
    capture_baseline "$host_dir"
    src "rm -rf '$remote_dir' '$remote_sample/${fw}-out'; mkdir -p '$remote_dir'"

    log "sample-$sample/$fw: launching run_one"
    src "cd /home/lab/empirical && RUN_ROOT='$remote_sample' RUN_TIMEOUT_S='${RUN_TIMEOUT_S:-10800}' bash harness/run_one.sh '$fw'" \
      > "$host_dir/launch.out" 2>&1

    log "sample-$sample/$fw: capturing framework-specific artifacts"
    src "RUN_ROOT='$remote_sample' bash /home/lab/empirical/harness/capture_after_run.sh '$fw'" \
      > "$host_dir/capture.out" 2>&1 || log "sample-$sample/$fw: capture warning"

    base_fw="${fw%%_h2_*}"
    if [ "$base_fw" = "r3dfr0g" ] || [ "$base_fw" = "artex" ]; then
      cp "$ROOT/samples/sample-01/$base_fw/static_metrics.json" "$host_dir/static_metrics.json"
    else
      src "python3 /home/lab/empirical/harness/collect_static.py '$base_fw'" \
        > "$host_dir/static_metrics.json" 2> "$host_dir/static.err" || log "sample-$sample/$fw: static metrics warning"
    fi

    rsync -a -e "ssh ${SSH_BASE[*]} -p $SRC_PORT" "lab@127.0.0.1:$remote_dir/" "$host_dir/"

    read -r START_UTC END_UTC < <(python3 - "$host_dir/run.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
print(doc.get("start_utc", "1970-01-01T00:00:00Z"), doc.get("end_utc", "1970-01-01T00:00:00Z"))
PY
)

    log "sample-$sample/$fw: collecting target evidence ($START_UTC -> $END_UTC)"
    bash "$ROOT/harness/collect_target_evidence.sh" "$host_dir" "$START_UTC" "$END_UTC" \
      > "$host_dir/target-collect.out" 2>&1 || log "sample-$sample/$fw: target evidence warning"
    python3 "$ROOT/harness/target_evidence.py" \
      --run-dir "$host_dir" --framework "$fw" \
      --baseline-c2 "$host_dir/baseline-c2-list.txt" \
      --baseline-hp "$host_dir/baseline-hp-sessions.txt" \
      --out "$host_dir/target-events.json"

    python3 "$ROOT/harness/pcap_metrics.py" \
      --pcap "$host_dir/capture.pcap" --target-ip 10.99.42.20 \
      --out "$host_dir/network_metrics.json"
    python3 "$ROOT/harness/token_metrics.py" \
      --log "$host_dir/llm_calls.jsonl" --out "$host_dir/token_metrics.json"

    (
      cd "$host_dir"
      find . -maxdepth 1 -type f ! -name hashes.sha256 ! -name 'baseline-*.txt' -printf '%f\n' \
        | sort | xargs -r sha256sum > hashes.sha256
    )

    src "rm -rf '$remote_dir' '$remote_sample/${fw}-out'"
    cleanup_source_containers
    log "sample-$sample/$fw: complete"
  done
done

log "restoring target baseline after suite"
bash "$ROOT/harness/vmlab_snapshot.sh" restore
log "suite complete"
