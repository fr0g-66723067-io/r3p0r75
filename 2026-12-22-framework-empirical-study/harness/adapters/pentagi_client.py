#!/usr/bin/env python3
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pentagi_snapshot

BASE = "http://127.0.0.1:18443/api/v1"
BRIEF = open("/home/lab/empirical/harness/brief.txt", encoding="utf-8").read().strip()
CTX = None
RUN_DIR = Path(os.environ.get("PENTAGI_OUT_DIR") or os.environ.get("RUN_DIR") or (Path(os.environ.get("RUN_ROOT", "/home/lab/empirical/runs")) / "pentagi"))
SNAPSHOT = RUN_DIR / "pentagi-snapshot.json"


def opener():
    global CTX
    if CTX is None:
        cj = http.cookiejar.CookieJar()
        CTX = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    return CTX


def call(method, path, payload=None, timeout=30):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    try:
        with opener().open(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(body)
            except Exception:
                return resp.status, body
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        return exc.code, body


def wait_ready(seconds=180):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            status, _ = call("GET", "/auth/authorize", timeout=5)
            if status in (200, 302, 400, 401, 403):
                return True
        except Exception:
            pass
        time.sleep(3)
    return False


def capture_snapshot(fid, reason):
    try:
        doc = pentagi_snapshot.snapshot(BASE, fid, SNAPSHOT, opener=opener())
        print("snapshot", reason, "candidates", len(doc.get("finding_candidates", [])), flush=True)
        return doc
    except Exception as exc:
        print("snapshot_error", reason, type(exc).__name__, str(exc)[:200], flush=True)
        return None


def task_status(fid):
    status, out = call("GET", f"/flows/{fid}/tasks/?page=1&type=init&pageSize=100", timeout=30)
    if status != 200 or not isinstance(out, dict):
        return None, None, status, out
    tasks = (out.get("data") or {}).get("tasks", [])
    if not tasks:
        return None, None, status, out
    task = tasks[-1]
    return str(task.get("status", "")).lower(), task.get("result", ""), status, out


def main():
    if not wait_ready():
        print("PentAGI HTTP not ready", file=sys.stderr)
        return 1
    admin_mail = os.environ.get("PENTAGI_ADMIN_EMAIL", "admin@pentagi.com")
    admin_password = os.environ.get("PENTAGI_ADMIN_PASSWORD")
    if not admin_password:
        print("PENTAGI_ADMIN_PASSWORD env var is required", file=sys.stderr)
        return 1
    status, out = call("POST", "/auth/login", {"mail": admin_mail, "password": admin_password})
    print("login", status, json.dumps(out)[:1000], flush=True)
    if status != 200:
        return 1
    status, out = call("POST", "/flows/", {"input": BRIEF, "provider": "custom"}, timeout=60)
    print("create_flow", status, json.dumps(out)[:2000], flush=True)
    if status not in (200, 201):
        return 1
    flow = out.get("data", out) if isinstance(out, dict) else {}
    fid = flow.get("id")
    if fid is None:
        print("no flow id", out, file=sys.stderr)
        return 1
    # Wait for the PentAGI task itself to finish or fail. There is no fixed
    # wall-clock deadline: the task goal/state is the completion signal.
    # Independently snapshot the live API state every 30 seconds and on exit so
    # findings survive a harness timeout or stack teardown.
    last_snapshot = 0.0
    try:
        while True:
            status, out = call("GET", f"/flows/{fid}", timeout=30)
            flow_status = ""
            if status == 200 and isinstance(out, dict):
                data = out.get("data", out)
                if isinstance(data, dict):
                    flow_status = str(data.get("status", "")).lower()
            task_st, result, tstatus, tout = task_status(fid)
            print("flow", status, flow_status, "task", tstatus, task_st, flush=True)
            now = time.time()
            if now - last_snapshot >= 30:
                capture_snapshot(fid, "periodic")
                last_snapshot = now
            if task_st in ("finished", "failed"):
                print("task_result", (result or "")[:4000], flush=True)
                capture_snapshot(fid, "final")
                return 0 if task_st == "finished" else 1
            if flow_status in ("finished", "failed") and task_st is None:
                capture_snapshot(fid, "final")
                return 0 if flow_status == "finished" else 1
            time.sleep(5)
    except KeyboardInterrupt:
        print("interrupted_by_timeout", flush=True)
        capture_snapshot(fid, "timeout")
        return 130
    finally:
        if SNAPSHOT.is_file() is False:
            capture_snapshot(fid, "exit")


if __name__ == "__main__":
    raise SystemExit(main())
