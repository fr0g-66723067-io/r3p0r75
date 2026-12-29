#!/usr/bin/env bash
set -euo pipefail
sudo docker network inspect fw-hexstrike >/dev/null 2>&1 || sudo docker network create fw-hexstrike >/dev/null
sudo docker rm -f hexstrike-ai >/dev/null 2>&1 || true
sudo docker run -d --name hexstrike-ai --network fw-hexstrike \
  -p 127.0.0.1:18888:8888 --entrypoint python3 hexstrike-ai:nmap hexstrike_server.py >/dev/null
exec python3 /home/lab/empirical/harness/adapters/hexstrike_client.py
