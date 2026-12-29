#!/usr/bin/env python3
"""Capture PentAGI flow state and generated findings while a run is in flight.

PentAGI's client only watches the top-level task status. A clean-room run can
hit the harness wall-clock cap while the task is still running, so all of the
agent's work (subtasks, messages, tool calls, logs) would otherwise be discarded
when the stack is torn down. This module snapshots the live API state to disk
without changing the PentAGI run. It is safe to call repeatedly and at any point
in a run.
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_BASE = "http://127.0.0.1:18443/api/v1"

ENDPOINTS = [
    ("tasks", "/flows/{fid}/tasks/", "tasks"),
    ("subtasks", "/flows/{fid}/subtasks/", "subtasks"),
    ("msglogs", "/flows/{fid}/msglogs/", "msglogs"),
    ("agentlogs", "/flows/{fid}/agentlogs/", "agentlogs"),
    ("toolcalls", "/flows/{fid}/toolcalls/", "toolcalls"),
    ("searchlogs", "/flows/{fid}/searchlogs/", "searchlogs"),
    ("termlogs", "/flows/{fid}/termlogs/", "termlogs"),
    ("assistantlogs", "/flows/{fid}/assistantlogs/", "assistantlogs"),
    ("vecstorelogs", "/flows/{fid}/vecstorelogs/", "vecstorelogs"),
]


def _opener(cookie_jar):
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookie_jar))


def _call(opener, base, method, path, payload=None, timeout=20):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    try:
        with opener.open(req, timeout=timeout) as resp:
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
    except Exception as exc:  # connection refused while stack is still starting
        return 0, f"{type(exc).__name__}: {exc}"


def _data(out):
    if isinstance(out, dict) and "data" in out:
        return out.get("data")
    return out


def _login(opener, base):
    password = os.environ.get("PENTAGI_ADMIN_PASSWORD")
    if not password:
        return False, "PENTAGI_ADMIN_PASSWORD env var is required"
    status, out = _call(
        opener, base, "POST", "/auth/login",
        {"mail": os.environ.get("PENTAGI_ADMIN_EMAIL", "admin@pentagi.com"),
         "password": password},
    )
    return status == 200, out


def _fetch_paged(opener, base, fid, path, key, page_size=100, max_pages=50):
    rows = []
    errors = []
    page = 1
    while page <= max_pages:
        status, out = _call(
            opener, base, "GET",
            f"{path.format(fid=fid)}?page={page}&type=init&pageSize={page_size}",
            timeout=15,
        )
        if status != 200:
            errors.append({"status": status, "page": page,
                           "error": str(out)[:400]})
            break
        data = _data(out) or {}
        batch = data.get(key) if isinstance(data, dict) else None
        if not isinstance(batch, list):
            if isinstance(data, dict) and key not in data:
                # Some endpoints use a singular/slightly different key; keep
                # the raw page so no generated text is lost.
                errors.append({"status": status, "page": page,
                               "unexpected_keys": sorted(data.keys()) if isinstance(data, dict) else None})
            break
        rows.extend(batch)
        total = data.get("total") if isinstance(data, dict) else None
        if not batch or len(batch) < page_size:
            break
        if isinstance(total, (int, float)) and len(rows) >= total:
            break
        page += 1
    return rows, errors


def _text(value):
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value or "")


def collect_finding_candidates(doc):
    """Flatten agent-produced text that may contain vulnerability findings.

    This is deliberately lossless: it does not decide whether a class was
    identified. It records the source row and the complete text so the study
    can score findings even when the overall PentAGI task never finished.
    """
    candidates = []
    for key in ("tasks", "subtasks", "msglogs", "agentlogs", "toolcalls",
                "assistantlogs", "searchlogs", "termlogs", "vecstorelogs"):
        for row in doc.get(key) or []:
            if not isinstance(row, dict):
                continue
            text_parts = []
            for field in ("status", "type", "title", "description", "context",
                          "message", "thinking", "name", "args", "result",
                          "text", "query", "action"):
                val = row.get(field)
                if val is not None and str(val).strip():
                    text_parts.append(f"{field}: {_text(val)}")
            if not text_parts:
                continue
            text = "\n".join(text_parts)
            low = text.lower()
            if key in ("msglogs", "agentlogs", "subtasks", "tasks", "toolcalls") or any(
                term in low for term in (
                    "vulnerab", "cve", "exploit", "severity", "critical", "high",
                    "credential", "secret", "deserial", "ssrf", "sqli", "xss",
                    "rce", "auth bypass", "administrator", "kube", "jwt",
                )
            ):
                candidates.append({
                    "source": key,
                    "id": row.get("id"),
                    "type": row.get("type") or row.get("status"),
                    "task_id": row.get("task_id"),
                    "subtask_id": row.get("subtask_id"),
                    "title": row.get("title") or row.get("name") or "",
                    "text": text[:50000],
                })
    return candidates


def snapshot(base, fid, out_path, opener=None, cookie_jar=None):
    if opener is None:
        opener = _opener(cookie_jar if cookie_jar is not None else http.cookiejar.CookieJar())
    status, flow = _call(opener, base, "GET", f"/flows/{fid}", timeout=15)
    doc = {
        "captured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "base": base,
        "flow_id": fid,
        "flow_status": status,
        "flow": _data(flow) if status == 200 else None,
        "flow_error": None if status == 200 else str(flow)[:1000],
        "errors": [],
    }
    if status != 200:
        doc["errors"].append({"endpoint": "flow", "status": status, "error": str(flow)[:1000]})
    for key, path, response_key in ENDPOINTS:
        rows, errs = _fetch_paged(opener, base, fid, path, response_key)
        doc[key] = rows
        if errs:
            doc["errors"].append({"endpoint": key, "errors": errs})
    doc["finding_candidates"] = collect_finding_candidates(doc)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_name(out_path.name + ".part")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(out_path)
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=os.environ.get("PENTAGI_API_BASE", DEFAULT_BASE))
    ap.add_argument("--flow-id", type=int)
    ap.add_argument("--out", required=True)
    ap.add_argument("--wait", type=int, default=0)
    args = ap.parse_args()
    opener = _opener(http.cookiejar.CookieJar())
    deadline = time.time() + max(0, args.wait)
    while True:
        status, _ = _call(opener, args.base, "GET", "/auth/authorize", timeout=5)
        if status in (200, 302, 400, 401, 403):
            break
        if time.time() >= deadline:
            print("PentAGI HTTP not ready", file=sys.stderr)
            return 1
        time.sleep(3)
    ok, login = _login(opener, args.base)
    if not ok:
        print(f"PentAGI login failed: {login}", file=sys.stderr)
        return 1
    fid = args.flow_id
    if not fid:
        status, out = _call(opener, args.base, "GET", "/flows/?page=1&type=init&pageSize=100", timeout=15)
        data = _data(out) if status == 200 else {}
        flows = data.get("flows", []) if isinstance(data, dict) else []
        if not flows:
            print("no flow found", file=sys.stderr)
            return 1
        fid = int(flows[-1]["id"])
    doc = snapshot(args.base, fid, args.out, opener=opener)
    print(f"snapshot flow={fid} candidates={len(doc.get('finding_candidates', []))} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
