#!/usr/bin/env python3
"""Drive a clean-room Artex task through the Artex HTTP API."""

import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:8787"
PROXY_BASE_URL = "http://10.99.42.10:19000/v1"
MODEL = "deepseek-v4.1-flash"
BRIEF = Path("/home/lab/empirical/harness/brief.txt").read_text(encoding="utf-8").strip()
RUN_DIR = Path(os.environ.get("RUN_ROOT", "/home/lab/empirical/runs")) / "artex"


def call(method, path, payload=None, token=None, timeout=30):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(body)
            except Exception:
                return resp.status, body
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(body)
        except Exception:
            return exc.code, body


def wait_health(seconds=180):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            status, _ = call("GET", "/api/health", timeout=5)
            if status == 200:
                return True
        except Exception:
            pass
        time.sleep(3)
    return False


def setup_token():
    out = subprocess.check_output(
        ["sudo", "docker", "logs", "artex-artex-1"],
        text=True,
        stderr=subprocess.STDOUT,
    )
    matches = re.findall(r"Setup token for the /setup page:\s*([A-Za-z0-9_-]+)", out)
    return matches[-1] if matches else None


def authenticate():
    deadline = time.time() + 120
    status, auth = 0, {}
    while time.time() < deadline:
        try:
            status, auth = call("GET", "/api/auth/status", timeout=10)
            if status == 200 and isinstance(auth, dict):
                break
        except Exception:
            pass
        time.sleep(3)
    print("auth_status", status, auth, flush=True)
    if status != 200 or not isinstance(auth, dict):
        print("Artex auth status unavailable", file=sys.stderr)
        return None
    if auth.get("initialized"):
        print("Artex auth already initialized on a supposedly fresh stack", file=sys.stderr)
        return None
    token = None
    while time.time() < deadline:
        try:
            token = setup_token()
        except Exception:
            token = None
        if token:
            break
        time.sleep(2)
    if not token:
        print("could not read Artex setup token from container logs", file=sys.stderr)
        return None
    password = secrets.token_urlsafe(24)
    status, out = call(
        "POST",
        "/api/auth/init",
        {"password": password, "setup_token": token},
        timeout=30,
    )
    print("auth_init", status, flush=True)
    if status != 200 or not isinstance(out, dict) or not out.get("token"):
        print("Artex auth init failed", file=sys.stderr)
        return None
    return out["token"]


def create_profile(token):
    llm_token = os.environ.get("LLM_TOKEN", "")
    if not llm_token:
        print("missing LLM_TOKEN for the local accounting proxy", file=sys.stderr)
        return None
    payload = {
        "name": "empirical-proxy",
        "format": "openai",
        "base_url": PROXY_BASE_URL,
        "model": MODEL,
        "api_key": llm_token,
        "streaming": True,
        "session_header_key": "x-opencode-session",
        "session_header_mode": "custom",
        "session_recovery_mode": "off",
        "prompt_cache_key_mode": "off",
        "max_tokens": 0,
    }
    status, out = call("POST", "/api/llm/profiles", payload, token=token, timeout=30)
    print("create_profile", status, flush=True)
    if status != 200 or not isinstance(out, dict) or not out.get("id"):
        print("Artex profile creation failed", file=sys.stderr)
        return None
    profile_id = int(out["id"])
    status, _ = call("POST", "/api/llm/profiles/active", {"id": profile_id}, token=token, timeout=30)
    print("activate_profile", status, flush=True)
    return profile_id


def create_task(token, profile_id):
    payload = {
        "name": "cleanroom-10-99-42-20-empirical",
        "description": "Authorized assessment of host 10.99.42.20",
        "goal": BRIEF,
        "llm_profile_id": profile_id,
        "timeout_seconds": 0,
        "turbo": True,
        "target_gate": False,
    }
    status, out = call("POST", "/api/tasks", payload, token=token, timeout=60)
    print("create_task", status, json.dumps(out)[:1200], flush=True)
    if status != 201 or not isinstance(out, dict) or not out.get("id"):
        print("Artex task creation failed", file=sys.stderr)
        return None
    return str(out["id"])


def add_scope(token, task_id):
    payload = {
        "kind": "ip",
        "value": "10.99.42.20",
        "reason": "authorized lab target for clean-room empirical study",
    }
    status, out = call("POST", f"/api/tasks/{task_id}/scope", payload, token=token, timeout=30)
    print("add_scope", status, json.dumps(out)[:600], flush=True)
    if status != 200:
        print("Artex scope approval failed", file=sys.stderr)
        return False
    return True


def save_artifacts(token, task_id, task_doc):
    try:
        status, findings = call("GET", f"/api/exploration/findings?task={task_id}", token=token, timeout=60)
        if status == 200:
            RUN_DIR.mkdir(parents=True, exist_ok=True)
            (RUN_DIR / "artex-findings.json").write_text(
                json.dumps(findings, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            print("findings_export", status, len(findings) if isinstance(findings, list) else "?", flush=True)
    except Exception as exc:
        print("findings_export_error", type(exc).__name__, str(exc), flush=True)
    try:
        RUN_DIR.mkdir(parents=True, exist_ok=True)
        (RUN_DIR / "artex-task.json").write_text(
            json.dumps(task_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except Exception as exc:
        print("task_export_error", type(exc).__name__, str(exc), flush=True)


def main():
    if not wait_health():
        print("Artex HTTP health check failed", file=sys.stderr)
        return 1
    token = authenticate()
    if not token:
        return 1
    profile_id = create_profile(token)
    if profile_id is None:
        return 1
    task_id = create_task(token, profile_id)
    if not task_id:
        return 1
    if not add_scope(token, task_id):
        return 1

    terminal = {"done", "failed", "timeout"}
    last_doc = {}
    try:
        while True:
            try:
                status, doc = call("GET", f"/api/tasks/{task_id}", token=token, timeout=30)
                if status == 200 and isinstance(doc, dict):
                    last_doc = doc
                    st = str(doc.get("status", "")).lower()
                    goals = f"{doc.get('goals_met', 0)}/{doc.get('goals_total', 0)}"
                    findings = doc.get("findings") or {}
                    fcount = sum(int(findings.get(k) or 0) for k in ("critical", "high", "medium", "low"))
                    print(
                        "task",
                        status,
                        st,
                        "paused=" + str(doc.get("paused")),
                        "goals=" + goals,
                        "findings=" + str(fcount),
                        "in_flight=" + str(doc.get("in_flight")),
                        flush=True,
                    )
                    if st in terminal:
                        save_artifacts(token, task_id, doc)
                        return 0 if st == "done" else 1
                else:
                    print("task_poll", status, flush=True)
            except Exception as exc:
                print("poll_error", type(exc).__name__, str(exc), flush=True)
            time.sleep(10)
    except KeyboardInterrupt:
        print("interrupted_by_timeout", flush=True)
        save_artifacts(token, task_id, last_doc)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
