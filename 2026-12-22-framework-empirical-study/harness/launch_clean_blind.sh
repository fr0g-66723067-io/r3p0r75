#!/usr/bin/env bash
set -euo pipefail
RUN_ROOT="${RUN_ROOT:-/home/lab/empirical/runs/blind}"
mkdir -p "$RUN_ROOT"
export RUN_ROOT
nohup bash /home/lab/empirical/harness/run_one.sh r3dfr0g > "$RUN_ROOT/launch.out" 2>&1 < /dev/null &
echo $! > "$RUN_ROOT/run.pid"
echo "started pid=$! run_root=$RUN_ROOT"
