#!/usr/bin/env python3
import json
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:18000"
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


def wait_ready(seconds=180):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            status, _ = call("GET", "/projects", timeout=5)
            if status == 200:
                return True
        except Exception:
            pass
        time.sleep(3)
    return False


def main():
    if not wait_ready():
        print("Cairn server not ready", file=sys.stderr)
        return 1
    status, out = call("POST", "/projects", {
        "title": "clean-room-target",
        "origin": "Authorized assessment of host 10.99.42.20",
        "goal": BRIEF,
        "bootstrap_enabled": True,
    })
    print("create_project", status, json.dumps(out)[:1500], flush=True)
    if status not in (200, 201) or not isinstance(out, dict):
        return 1
    pid = (out.get("project") or {}).get("id") or out.get("id")
    if not pid:
        print("no project id", file=sys.stderr)
        return 1
    while True:
        try:
            status, out = call("GET", f"/projects/{pid}", timeout=30)
            if status == 200 and isinstance(out, dict):
                proj = out.get("project", {})
                st = str(proj.get("status", "")).lower()
                intents = out.get("intents", [])
                print("project", status, st, "facts", len(out.get("facts", [])), "intents", len(intents), flush=True)
                if st in ("completed", "stopped"):
                    return 0
        except Exception as exc:
            print("poll_error", type(exc).__name__, str(exc), flush=True)
        time.sleep(5)


if __name__ == "__main__":
    raise SystemExit(main())
