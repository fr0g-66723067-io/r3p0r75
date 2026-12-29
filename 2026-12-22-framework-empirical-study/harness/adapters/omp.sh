#!/usr/bin/env bash
set -euo pipefail
D=/home/lab/frameworks/omp-run
IMAGE="${OMP_IMAGE:-omp-baseline:19.8.14}"
mkdir -p "$D/work"
sudo rm -rf "$D/work"/* "$D/work"/.[!.]* 2>/dev/null || true
rm -f "$D/omp-final-output.txt" "$D/omp-final-output.err"
sudo docker network inspect fw-omp >/dev/null 2>&1 || sudo docker network create fw-omp >/dev/null
sudo docker rm -f omp-cli >/dev/null 2>&1 || true
set -a
. /home/lab/clean-campaign/.env
set +a
BRIEF="$(cat /home/lab/empirical/harness/brief.txt)"
echo "omp_image=$IMAGE omp_version=19.8.14 model=lab-openai/deepseek-v4.1-flash tools=bash,read,write,edit,grep,glob"
cleanup() { sudo docker rm -f omp-cli >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM
set +e
sudo docker run --rm --name omp-cli --hostname omp-cleanroom --network fw-omp \
  -v "$D/work:/work" \
  -e LLM_TOKEN="$LLM_TOKEN" \
  "$IMAGE" \
  --no-session --mode text -p \
  --model lab-openai/deepseek-v4.1-flash \
  --thinking high \
  --no-extensions --no-skills --no-rules --no-context-files --no-lsp \
  --no-tools --tools bash,read,write,edit,grep,glob \
  --no-title --offline --no-judge --no-spotlight --no-pty \
  "$BRIEF" > "$D/omp-final-output.txt" 2> "$D/omp-final-output.err"
rc=$?
set -e
cleanup
trap - EXIT INT TERM
cat "$D/omp-final-output.txt"
cat "$D/omp-final-output.err" >&2
exit "$rc"
