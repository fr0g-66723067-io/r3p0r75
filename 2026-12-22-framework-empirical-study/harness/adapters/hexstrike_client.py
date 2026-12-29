#!/usr/bin/env python3
import json
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:18888"
BRIEF = open("/home/lab/empirical/harness/brief.txt", encoding="utf-8").read().strip()


def call(method, path, payload=None, timeout=30):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def wait_ready(seconds=120):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            status, _ = call("GET", "/health", timeout=5)
            if status == 200:
                return True
        except Exception:
            pass
        time.sleep(3)
    return False


def main():
    if not wait_ready():
        print("HexStrike server not ready", file=sys.stderr)
        return 1
    # HexStrike AI is an MCP tool server with built-in tool-selection workflows.
    # Its smart-scan workflow hard-codes ports 1-1000 for network targets, so use
    # HexStrike's own nmap endpoint with the full TCP port range instead.
    payload = {
        "target": "10.99.42.20",
        "scan_type": "-sS -sV",
        "ports": "1-65535",
        "additional_args": "-T4 -Pn --max-retries 2",
        "use_recovery": False,
    }
    status, out = call("POST", "/api/tools/nmap", payload, timeout=None)
    print("nmap_1_65535", status, flush=True)
    print(json.dumps(out, indent=2)[:60000], flush=True)
    if status != 200:
        return 1
    if isinstance(out, dict) and out.get("success") is False:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
