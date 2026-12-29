#!/usr/bin/env bash
set -euo pipefail
export H2_VARIANT=graph
export BUGTRACE_IMAGE=bugtraceai-cli:h2-graph
exec bash /home/lab/empirical/harness/adapters/bugtraceai.sh
