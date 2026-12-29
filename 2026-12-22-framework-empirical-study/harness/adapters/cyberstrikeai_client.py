#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:18088"
BRIEF = open("/home/lab/empirical/harness/brief.txt", encoding="utf-8").read().strip()
RUN_DIR = Path(os.environ.get("RUN_DIR") or ".")


def admin_password():
    try:
        out = subprocess.check_output(["sudo", "docker", "logs", "cyberstrike-ai"], text=True, stderr=subprocess.STDOUT)
        out = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out)
        m = re.search(r"Password\s+([A-Za-z0-9_-]+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    try:
        return open("/home/lab/frameworks/cyberstrikeai-run/admin.password", encoding="utf-8").read().strip()
    except Exception:
        return None


def call(method, path, payload=None, token=None, timeout=30):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", "replace")
        try:
            return resp.status, json.loads(body)
        except Exception:
            return resp.status, body


def wait_http(seconds=180):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            req = urllib.request.Request(BASE + "/api/auth/validate")
            urllib.request.urlopen(req, timeout=3)
            return True
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                return True
        except Exception:
            pass
        time.sleep(3)
    return False


def stream_agent(token, message):
    payload = json.dumps({"message": message}).encode()
    req = urllib.request.Request(BASE + "/api/agent/stream", data=payload, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Accept", "text/event-stream")
    with urllib.request.urlopen(req, timeout=None) as resp:
        while True:
            line = resp.readline()
            if not line:
                break
            text = line.decode("utf-8", "replace").rstrip()
            if text:
                print(text, flush=True)
            if '"done"' in text or text.strip() == "data: [DONE]":
                break
    return 0




def _save_deep_snapshot(doc, name="deep-assessment-snapshot.json"):
    try:
        RUN_DIR.mkdir(parents=True, exist_ok=True)
        tmp = RUN_DIR / (name + ".part")
        tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(RUN_DIR / name)
    except Exception as exc:
        print("deep_snapshot_error", type(exc).__name__, str(exc)[:200], flush=True)


def _fetch_deep_vulns(token, did):
    items = []
    offset = 0
    pages = 0
    total = None
    while pages < 50:
        pages += 1
        status, out = call("GET", f"/api/deep-assessments/{did}/vulnerabilities?limit=100&offset={offset}", token=token)
        if status != 200 or not isinstance(out, dict):
            break
        batch = out.get("vulnerabilities") or []
        if not isinstance(batch, list) or not batch:
            total = out.get("total") if total is None else total
            break
        items.extend(batch)
        total = out.get("total", total)
        offset = out.get("next_offset", offset + len(batch))
        if out.get("has_more") is False:
            break
        if isinstance(total, int) and len(items) >= total:
            break
    return {"vulnerabilities": items, "total": total if total is not None else len(items)}


def run_deep_assessment(token):
    """Graph-active CyberStrikeAI path: Deep Assessment dependency planner."""
    # CyberStrikeAI's goal decomposer turns the generic brief's sentence
    # "Do not attack other hosts or services." into a deny constraint that the
    # scope guard naively parses as excluding the target IP itself
    # (excluded_ip), leaving the deep workflow unable to send any probe. Keep
    # the target and authorization intact but omit that parser-triggering
    # sentence for the deep arm only; the deviation is recorded in h2 notes.
    deep_brief = BRIEF.replace(
        " Work only against this host. Do not attack other hosts or services.",
        " Stay within the authorized target host.",
    )
    print("deep_brief_variant=scope_guard_safe", flush=True)
    status, options = call("GET", "/api/deep-assessments/options", token=token)
    print("deep_options", status, json.dumps(options)[:2000] if not isinstance(options, str) else options[:2000], flush=True)
    if status != 200 or not isinstance(options, dict):
        return 1
    models = options.get("models") or []
    roles = options.get("roles") or []
    model = None
    if isinstance(models, list) and models:
        preferred = [m for m in models if isinstance(m, dict) and m.get("id") in ("opencode", "default")]
        chosen = preferred[0] if preferred else models[0]
        model = chosen.get("id") if isinstance(chosen, dict) else None
    role = None
    if isinstance(roles, list) and roles:
        chosen_role = roles[0]
        role = chosen_role.get("name") if isinstance(chosen_role, dict) else None
    payload = {
        "name": "empirical-deep-assessment",
        "objective": deep_brief,
        # CyberStrikeAI's deep-assessment "scope" field is 补充限制与排除项
        # (supplementary restrictions/exclusions), NOT the allow-list. Passing
        # the target IP there made the scope gate exclude the only target and
        # block every probe in waiting_input. Leave supplementary scope empty
        # and acceptance criteria inherited from the objective.
        "scope": "",
        "criteria": deep_brief,
        "language": "en-US",
        # Goal decomposition emits a natural-language deny constraint that
        # CyberStrikeAI's scope guard naively parses as excluding the target
        # IP itself (excluded_ip). Run the deep assessment dependency planner
        # directly on the objective so the graph path can execute.
        "decompose_goals": False,
        "auto_resume": True,
        "concurrency": 2,
        "hitl_policy": "off",
    }
    if model:
        payload["model"] = model
    if role:
        payload["role"] = role
    status, out = call("POST", "/api/deep-assessments", payload, token=token)
    print("deep_create", status, json.dumps(out)[:2000] if not isinstance(out, str) else out[:2000], flush=True)
    if status not in (200, 201) or not isinstance(out, dict):
        return 1
    task = out.get("task") or out.get("data") or out
    did = task.get("id") if isinstance(task, dict) else None
    revision = task.get("revision", 0) if isinstance(task, dict) else 0
    if not did:
        print("deep_no_id", out, file=sys.stderr)
        return 1
    status, start = call("POST", f"/api/deep-assessments/{did}/control/start", {"revision": revision}, token=token)
    print("deep_start", status, json.dumps(start)[:1000] if not isinstance(start, str) else start[:1000], flush=True)
    if status not in (200, 202):
        return 1
    last_snapshot = 0.0
    task_view = None
    runtime = None
    terminal = ("completed", "cancelled", "stopped_no_yield", "budget_exhausted", "failed", "needs_review", "waiting_input")
    try:
        while True:
            status, view = call("GET", f"/api/deep-assessments/{did}?runtime=true", token=token)
            if status == 200 and isinstance(view, dict):
                task_view = view.get("task") if isinstance(view.get("task"), dict) else view
                runtime = view.get("runtime")
                state = str(task_view.get("status", "")).lower()
                rev = task_view.get("revision")
                steps = task_view.get("steps") or []
                counts = {}
                for st in steps:
                    if isinstance(st, dict):
                        key = str(st.get("status", ""))
                        counts[key] = counts.get(key, 0) + 1
                print("deep", state, "rev", rev, "steps", len(steps), counts, flush=True)
                now = time.time()
                if now - last_snapshot >= 30:
                    vulns = _fetch_deep_vulns(token, did)
                    _save_deep_snapshot({"task": task_view, "runtime": runtime, "vulnerabilities": vulns})
                    last_snapshot = now
                if state in terminal:
                    vulns = _fetch_deep_vulns(token, did)
                    _save_deep_snapshot({"task": task_view, "runtime": runtime, "vulnerabilities": vulns, "terminal_state": state})
                    status, report = call("GET", f"/api/deep-assessments/{did}/report", token=token)
                    if isinstance(report, (dict, str)):
                        _save_deep_snapshot({"report": report, "state": state}, "deep-assessment-report.json")
                    print("deep_final", state, "vulnerabilities", vulns.get("total"), flush=True)
                    return 0 if state == "completed" else 1
            else:
                print("deep_poll_error", status, str(view)[:500], flush=True)
            time.sleep(10)
    except KeyboardInterrupt:
        print("interrupted_by_timeout", flush=True)
        try:
            vulns = _fetch_deep_vulns(token, did)
        except Exception:
            vulns = {"vulnerabilities": [], "total": None}
        _save_deep_snapshot({"task": task_view, "runtime": runtime, "vulnerabilities": vulns, "interrupted": True})
        try:
            status, report = call("GET", f"/api/deep-assessments/{did}/report", token=token)
            if isinstance(report, (dict, str)):
                _save_deep_snapshot({"report": report, "interrupted": True}, "deep-assessment-report.json")
        except Exception:
            pass
        return 130

def main():
    if not wait_http():
        print("CyberStrikeAI HTTP not ready", file=sys.stderr)
        return 1
    pw = admin_password()
    if not pw:
        print("could not determine CyberStrikeAI admin password", file=sys.stderr)
        return 1
    status, out = call("POST", "/api/auth/login", {"username": "admin", "password": pw})
    print("login", status, flush=True)
    token = out.get("token") if isinstance(out, dict) else None
    if not token:
        print("no token", out, file=sys.stderr)
        return 1
    try:
        if os.environ.get("H2_VARIANT") == "graph":
            return run_deep_assessment(token)
        return stream_agent(token, BRIEF)
    except KeyboardInterrupt:
        print("interrupted_by_timeout", flush=True)
        # Best-effort final view after timeout; client has no task id here unless
        # it is captured in run_deep_assessment. Normal streaming runs keep the
        # normal dashboard state under docker-data for capture_after_run.
        return 130
    except Exception as exc:
        print("agent_stream_error", type(exc).__name__, str(exc), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
