#!/usr/bin/env bash
set -euo pipefail
export H2_VARIANT=nodelegation
export STRIX_CLI_IMAGE=strix-cli:h2-nodelegation
exec bash /home/lab/empirical/harness/adapters/strix.sh
