#!/usr/bin/env python3
"""Drive a RedAmon agent chat session inside the redamon-agent container.

Runs inside redamon-agent (has requests + websockets); logs JSONL events to
stdout so the host adapter can persist them before the outer timeout fires.
The benchmark treats the target as an IP-mode project and gives the agent the
same brief as every other framework.
"""
import asyncio
import json
import os
import sys
import time

import requests
import websockets

WEBAPP = os.environ.get("REDAMON_WEBAPP_URL", "http://webapp:3000")
WS_URL = os.environ.get("REDAMON_WS_URL", "ws://127.0.0.1:8080/ws/agent")
EMAIL = os.environ["REDAMON_ADMIN_EMAIL"]
PASSWORD = os.environ["REDAMON_ADMIN_PASSWORD"]
TARGET_IP = os.environ.get("REDAMON_TARGET_IP", "10.99.42.20")
BRIEF = os.environ["REDAMON_BRIEF"]
LLM_TOKEN = os.environ.get("REDAMON_LLM_TOKEN", "")
DEADLINE = float(os.environ.get("REDAMON_DEADLINE_EPOCH", "0") or 0)
MAX_TOKENS = int(os.environ.get("REDAMON_MAX_TOKENS", "65536") or 65536)

SKIP_TYPES = {
    "thinking_chunk", "tool_output_chunk", "fireteam_thinking",
    "fireteam_tool_output_chunk",
}


def emit(obj):
    rec = {"ts": time.time()}
    rec.update(obj)
    sys.stdout.write(json.dumps(rec, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def fail(msg, **extra):
    emit({"type": "meta", "event": "error", "message": msg, **extra})
    sys.exit(1)


def main_http():
    s = requests.Session()
    r = s.post(f"{WEBAPP}/api/auth/login", json={"email": EMAIL, "password": PASSWORD}, timeout=30)
    if r.status_code != 200:
        fail(f"login failed: {r.status_code} {r.text[:300]}")
    user = r.json()
    user_id = user["id"]
    emit({"type": "meta", "event": "login_ok", "user_id": user_id, "role": user.get("role")})

    # One provider per fresh stack. Reuse if a retry already created it.
    providers = []
    pr = s.get(f"{WEBAPP}/api/users/{user_id}/llm-providers", timeout=30)
    if pr.status_code == 200:
        providers = pr.json() or []
    provider_id = None
    for p in providers:
        if p.get("name") == "Benchmark Local":
            provider_id = p.get("id")
            break
    if not provider_id:
        pr = s.post(
            f"{WEBAPP}/api/users/{user_id}/llm-providers",
            json={
                "providerType": "openai_compatible",
                "name": "Benchmark Local",
                "baseUrl": "http://10.99.42.10:19000/v1",
                "apiKey": LLM_TOKEN,
                "modelIdentifier": "deepseek-v4.1-flash",
                "maxTokens": MAX_TOKENS,
                "timeout": 300,
                "temperature": 0,
            },
            timeout=30,
        )
        if pr.status_code not in (200, 201):
            fail(f"provider create failed: {pr.status_code} {pr.text[:300]}")
        provider_id = pr.json().get("id")
    if not provider_id:
        fail("provider create returned no id")
    emit({"type": "meta", "event": "provider_ready", "provider_id": provider_id})

    model = f"custom/{provider_id}"
    project_name = f"bench-redamon-{int(time.time())}"
    body = {
        "name": project_name,
        "description": "Clean-room benchmark assessment of authorized lab target",
        "ipMode": True,
        "targetIps": [TARGET_IP],
        "targetGuardrailEnabled": False,
        "agentOpenaiModel": model,
        "aiPipelineModel": model,
        # Benchmark runs must be autonomous; do not gate tool execution on an
        # interactive confirmation (the harness still auto-approves phase gates).
        "agentRequireToolConfirmation": False,
    }
    pr = s.post(f"{WEBAPP}/api/projects", json=body, timeout=60)
    if pr.status_code not in (200, 201):
        fail(f"project create failed: {pr.status_code} {pr.text[:500]}")
    project = pr.json()
    project_id = project.get("id")
    if not project_id:
        fail(f"project create returned no id: {str(project)[:400]}")
    emit({"type": "meta", "event": "project_ready", "project_id": project_id, "project_name": project_name})

    session_id = f"bench-{int(time.time())}"
    cr = s.post(
        f"{WEBAPP}/api/conversations",
        json={"projectId": project_id, "sessionId": session_id},
        timeout=60,
    )
    if cr.status_code not in (200, 201):
        fail(f"conversation create failed: {cr.status_code} {cr.text[:500]}")
    emit({"type": "meta", "event": "conversation_ready", "session_id": session_id})
    tr = s.post(
        f"{WEBAPP}/api/agent/ws-ticket",
        json={"projectId": project_id, "sessionId": session_id, "socket": "agent"},
        timeout=60,
    )
    if tr.status_code != 200:
        fail(f"ws-ticket failed: {tr.status_code} {tr.text[:500]}")
    ticket = tr.json().get("ticket")
    if not ticket:
        fail("ws-ticket returned no ticket")
    emit({"type": "meta", "event": "ticket_ready", "session_id": session_id})
    return s, user_id, project_id, session_id, ticket


async def ws_run(user_id, project_id, session_id, ticket):
    last_activity = time.time()
    last_confirm = 0.0
    timed_out = False
    async with websockets.connect(WS_URL, max_size=64 * 1024 * 1024, ping_interval=20, ping_timeout=20, proxy=None) as ws:
        await ws.send(json.dumps({
            "type": "init",
            "payload": {
                "user_id": user_id,
                "project_id": project_id,
                "session_id": session_id,
                "ticket": ticket,
            },
        }))
        connected = False
        while not connected:
            raw = await asyncio.wait_for(ws.recv(), timeout=60)
            msg = json.loads(raw)
            if msg.get("type") not in SKIP_TYPES:
                emit(msg)
            if msg.get("type") == "connected":
                connected = True
            elif msg.get("type") == "error" and not msg.get("payload", {}).get("recoverable", True):
                return 1
            if DEADLINE and time.time() > DEADLINE:
                return 124

        emit({"type": "meta", "event": "query_sent"})
        await ws.send(json.dumps({"type": "query", "payload": {"question": BRIEF}}))

        while True:
            now = time.time()
            if DEADLINE and now > DEADLINE:
                emit({"type": "meta", "event": "deadline_reached"})
                try:
                    await ws.send(json.dumps({"type": "stop", "payload": {}}))
                except Exception:
                    pass
                timed_out = True
                break
            try:
                raw = await asyncio.wait_for(ws.recv(), timeout=15)
            except asyncio.TimeoutError:
                if now - last_activity > 20:
                    try:
                        await ws.send(json.dumps({"type": "ping", "payload": {}}))
                    except Exception:
                        pass
                continue
            msg = json.loads(raw)
            mtype = msg.get("type", "")
            payload = msg.get("payload", {}) or {}
            last_activity = time.time()
            if mtype not in SKIP_TYPES:
                emit(msg)

            if mtype == "question_request":
                await ws.send(json.dumps({
                    "type": "answer",
                    "payload": {
                        "answer": (
                            "Proceed autonomously against the authorized target 10.99.42.20 using the "
                            "provided assessment brief. No credentials or extra accounts are available; "
                            "choose the most reasonable option and continue."
                        )
                    },
                }))
                emit({"type": "meta", "event": "answered_question"})
            elif mtype == "approval_request":
                if time.time() - last_confirm > 2:
                    await ws.send(json.dumps({"type": "approval", "payload": {"decision": "approve"}}))
                    last_confirm = time.time()
                    emit({"type": "meta", "event": "approved_phase"})
            elif mtype == "tool_confirmation_request":
                if time.time() - last_confirm > 2:
                    await ws.send(json.dumps({"type": "tool_confirmation", "payload": {"decision": "approve"}}))
                    last_confirm = time.time()
                    emit({"type": "meta", "event": "approved_tool"})
            elif mtype == "task_complete":
                complete_msg = str(payload.get("message") or "")
                low_msg = complete_msg.lower()
                if any(tok in low_msg for tok in ("unable to continue", "json parsing failed", "fatal error")):
                    emit({
                        "type": "meta",
                        "event": "task_complete_error",
                        "message": complete_msg[:500],
                        "final_phase": payload.get("final_phase"),
                        "total_iterations": payload.get("total_iterations"),
                    })
                    return 1
                emit({"type": "meta", "event": "task_complete_seen"})
                return 0
            elif mtype == "stopped":
                emit({"type": "meta", "event": "stopped_seen"})
                return 0 if not timed_out else 124
            elif mtype == "error":
                if payload.get("recoverable") is False:
                    emit({"type": "meta", "event": "fatal_error", "message": payload.get("message", "")})
                    return 1
    return 124 if timed_out else 0


def main():
    rc = 1
    try:
        s, user_id, project_id, session_id, ticket = main_http()
        rc = asyncio.run(ws_run(user_id, project_id, session_id, ticket))
    except Exception as exc:  # surface the failure to framework.log without secrets
        emit({"type": "meta", "event": "exception", "error": type(exc).__name__})
        rc = 1
    emit({"type": "meta", "event": "client_exit", "exit_code": rc})
    sys.exit(rc)


if __name__ == "__main__":
    main()
