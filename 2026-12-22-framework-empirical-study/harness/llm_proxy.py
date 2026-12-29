#!/usr/bin/env python3
"""OpenAI-compatible reverse proxy with per-call token accounting.

Listens on plain HTTP for lab framework containers, forwards to the approved
OpenCode OpenAI-compatible endpoint over HTTPS, and writes sanitized per-call
metadata (never Authorization headers or prompt bodies) to JSONL.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def usage_dicts(obj):
    """Yield usage-like dictionaries from an OpenAI/Anthropic response object."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in ("usage", "token_usage", "metrics") and isinstance(value, dict):
                yield value
            yield from usage_dicts(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from usage_dicts(value)


def first_int(d: dict, names: tuple[str, ...]):
    for name in names:
        value = d.get(name)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value.is_integer():
            return int(value)
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return None


def first_number(d: dict, names: tuple[str, ...]):
    for name in names:
        value = d.get(name)
        if isinstance(value, bool):
            continue
        if isinstance(value, (int, float)):
            return float(value)
    return None


def normalize_usage(usages: list[dict]) -> dict:
    """Merge the last reported usage values from streamed/non-streamed responses."""
    merged = {
        "prompt_tokens": None,
        "completion_tokens": None,
        "total_tokens": None,
        "cached_tokens": None,
        "cache_read_input_tokens": None,
        "cache_creation_input_tokens": None,
        "reasoning_tokens": None,
        "cost": None,
        "raw_usage": None,
    }
    for usage in usages:
        prompt = first_int(usage, ("prompt_tokens", "input_tokens"))
        completion = first_int(usage, ("completion_tokens", "output_tokens"))
        total = first_int(usage, ("total_tokens", "tokens"))
        cached = first_int(usage, ("cached_tokens", "cache_read_input_tokens"))
        cache_read = first_int(usage, ("cache_read_input_tokens", "cached_tokens"))
        cache_create = first_int(usage, ("cache_creation_input_tokens",))
        details = usage.get("prompt_tokens_details")
        if isinstance(details, dict):
            if cached is None:
                cached = first_int(details, ("cached_tokens",))
            if cache_read is None:
                cache_read = first_int(details, ("cached_tokens",))
        details_out = usage.get("completion_tokens_details")
        if isinstance(details_out, dict) and merged["reasoning_tokens"] is None:
            merged["reasoning_tokens"] = first_int(details_out, ("reasoning_tokens",))
        cost = first_number(usage, ("cost", "total_cost", "estimated_cost"))
        if cost is not None:
            merged["cost"] = cost
        for key, value in (
            ("prompt_tokens", prompt),
            ("completion_tokens", completion),
            ("total_tokens", total),
            ("cached_tokens", cached),
            ("cache_read_input_tokens", cache_read),
            ("cache_creation_input_tokens", cache_create),
            ("reasoning_tokens", first_int(usage, ("reasoning_tokens",))),
        ):
            if value is not None:
                merged[key] = value
        # Keep the smallest useful raw usage object (no content/prompt fields).
        raw = {k: v for k, v in usage.items() if isinstance(v, (int, float, str, bool))}
        if raw:
            merged["raw_usage"] = raw
    return merged


class State:
    def __init__(self, args):
        self.args = args
        self.lock = threading.Lock()
        self.calls = 0
        self.total_tokens = 0
        # Preserve monotonic call IDs and token accounting when a proxy is
        # restarted against an existing append-only log (for example during a
        # live-run recovery). A fresh log starts at zero.
        if os.path.isfile(args.log):
            with open(args.log, encoding="utf-8") as existing:
                for seen, line in enumerate(existing, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except Exception:
                        continue
                    if not isinstance(record, dict):
                        continue
                    call_id = record.get("call_id")
                    if isinstance(call_id, int) and not isinstance(call_id, bool):
                        self.calls = max(self.calls, call_id)
                    else:
                        self.calls = max(self.calls, seen)
                    usage = record.get("usage") or {}
                    total = usage.get("total_tokens") if isinstance(usage, dict) else None
                    if isinstance(total, int) and not isinstance(total, bool):
                        self.total_tokens += total
        self.log = open(args.log, "a", encoding="utf-8", buffering=1)
        self.log_lock = threading.Lock()

    def next_call(self):
        with self.lock:
            self.calls += 1
            return self.calls

    def add_tokens(self, n):
        with self.lock:
            self.total_tokens += n

    def write(self, record):
        line = json.dumps(record, sort_keys=True, separators=(",", ":"))
        with self.log_lock:
            self.log.write(line + "\n")
            self.log.flush()

    def over_budget(self):
        a = self.args
        if a.max_calls and self.calls >= a.max_calls:
            return "max_calls"
        if a.max_total_tokens and self.total_tokens >= a.max_total_tokens:
            return "max_total_tokens"
        return None


class ProxyHandler(BaseHTTPRequestHandler):
    server_version = "framework-llm-proxy/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    @property
    def state(self) -> State:
        return self.server.state

    def _send_json(self, status: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _record(self, record: dict):
        self.state.write(record)

    def do_GET(self):
        self._proxy()

    def do_POST(self):
        self._proxy()

    def do_PUT(self):
        self._proxy()

    def do_DELETE(self):
        self._proxy()

    def _proxy(self):
        # Health checks are control-plane probes, not LLM calls: they must not
        # consume call/token budget or appear as recorded model requests.
        if self.path.split("?", 1)[0] == "/healthz":
            self._send_json(200, {
                "ok": True,
                "framework": self.state.args.framework,
                "calls": self.state.calls,
                "pid": os.getpid(),
            })
            return
        started = time.monotonic()
        ts = utc_now()
        call_id = self.state.next_call()
        budget_reason = self.state.over_budget()
        if budget_reason:
            self._record({
                "call_id": call_id,
                "ts_utc": ts,
                "framework": self.state.args.framework,
                "method": self.command,
                "path": self.path,
                "status": 429,
                "blocked": budget_reason,
                "duration_ms": round((time.monotonic() - started) * 1000, 3),
            })
            self._send_json(429, {"error": {"message": f"proxy budget exceeded: {budget_reason}"}})
            return

        length = int(self.headers.get("Content-Length") or "0")
        req_body = self.rfile.read(length) if length > 0 else b""
        request_model = None
        request_stream = False
        if req_body:
            try:
                parsed_req = json.loads(req_body.decode("utf-8", "replace"))
                if isinstance(parsed_req, dict):
                    request_model = parsed_req.get("model")
                    request_stream = bool(parsed_req.get("stream"))
            except Exception:
                pass

        upstream = urlsplit(self.state.args.upstream_base)
        incoming_path = urlsplit(self.path)
        path = incoming_path.path
        # Accept /v1/... or /fw/<name>/v1/... and map to upstream_base.
        prefix = f"/fw/{self.state.args.framework}"
        if path.startswith(prefix):
            path = path[len(prefix):] or "/"
        if path.startswith("/v1"):
            path = path[3:] or "/"
        elif path == "/v1":
            path = "/"
        if not path.startswith("/"):
            path = "/" + path
        upstream_path = upstream.path.rstrip("/") + path
        if incoming_path.query:
            upstream_path += "?" + incoming_path.query

        headers = {}
        for key, value in self.headers.items():
            lk = key.lower()
            if lk in ("host", "content-length", "connection", "accept-encoding"):
                continue
            headers[key] = value
        headers["Accept-Encoding"] = "identity"
        headers["Host"] = upstream.netloc
        if not any(k.lower() == "x-opencode-session" for k in headers):
            headers["x-opencode-session"] = f"empirical-{self.state.args.framework}"

        conn = None
        status = 502
        response_bytes = 0
        response_body = bytearray()
        usage_objects = []
        model = request_model
        error = None
        try:
            if upstream.scheme == "https":
                conn = http.client.HTTPSConnection(
                    upstream.hostname,
                    upstream.port or 443,
                    timeout=self.state.args.upstream_timeout,
                    context=ssl.create_default_context(),
                )
            else:
                conn = http.client.HTTPConnection(
                    upstream.hostname,
                    upstream.port or 80,
                    timeout=self.state.args.upstream_timeout,
                )
            conn.request(self.command, upstream_path, body=req_body if req_body else None, headers=headers)
            resp = conn.getresponse()
            status = resp.status
            self.send_response(status)
            passthrough_headers = []
            for key, value in resp.getheaders():
                lk = key.lower()
                if lk in ("connection", "transfer-encoding", "content-length", "keep-alive"):
                    continue
                passthrough_headers.append((key, value))
            content_type = resp.getheader("Content-Type") or ""
            is_sse = "text/event-stream" in content_type.lower()
            # Stream to client without buffering the whole response; capture usage only.
            self.send_header("Transfer-Encoding", "chunked")
            for key, value in passthrough_headers:
                self.send_header(key, value)
            self.end_headers()
            sse_buffer = ""
            while True:
                chunk = resp.read(8192)
                if not chunk:
                    break
                response_bytes += len(chunk)
                if len(response_body) < 8 * 1024 * 1024:
                    response_body.extend(chunk)
                self.wfile.write(f"{len(chunk):X}\r\n".encode("ascii"))
                self.wfile.write(chunk)
                self.wfile.write(b"\r\n")
                if is_sse:
                    sse_buffer += chunk.decode("utf-8", "replace")
                    while "\n" in sse_buffer:
                        line, sse_buffer = sse_buffer.split("\n", 1)
                        line = line.strip()
                        if not line.startswith("data:"):
                            continue
                        data = line[5:].strip()
                        if not data or data == "[DONE]":
                            continue
                        try:
                            obj = json.loads(data)
                        except Exception:
                            continue
                        if isinstance(obj, dict):
                            if isinstance(obj.get("model"), str):
                                model = obj["model"]
                            usage_objects.extend(usage_dicts(obj))
                else:
                    try:
                        obj = json.loads(chunk.decode("utf-8", "replace"))
                    except Exception:
                        obj = None
                    if isinstance(obj, dict):
                        if isinstance(obj.get("model"), str):
                            model = obj["model"]
                        usage_objects.extend(usage_dicts(obj))
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            if not is_sse and response_body:
                try:
                    obj = json.loads(bytes(response_body).decode("utf-8", "replace"))
                    if isinstance(obj, dict):
                        if isinstance(obj.get("model"), str):
                            model = obj["model"]
                        usage_objects.extend(usage_dicts(obj))
                except Exception:
                    pass
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            status = 502
            try:
                self._send_json(502, {"error": {"message": error}})
            except Exception:
                pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        usage = normalize_usage(usage_objects)
        total = usage.get("total_tokens")
        if total is None and usage.get("prompt_tokens") is not None and usage.get("completion_tokens") is not None:
            total = usage["prompt_tokens"] + usage["completion_tokens"]
        if total:
            self.state.add_tokens(total)
        record = {
            "call_id": call_id,
            "ts_utc": ts,
            "framework": self.state.args.framework,
            "method": self.command,
            "path": self.path,
            "upstream_path": upstream_path,
            "status": status,
            "duration_ms": round((time.monotonic() - started) * 1000, 3),
            "request_bytes": len(req_body),
            "request_sha256": sha256_bytes(req_body) if req_body else None,
            "response_bytes": response_bytes,
            "model": model,
            "stream": request_stream,
            "usage": usage,
            "error": error,
        }
        self._record(record)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=19000)
    ap.add_argument("--upstream-base", default="https://opencode.ai/inference/go/v1")
    ap.add_argument("--framework", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--upstream-timeout", type=float, default=600.0)
    ap.add_argument("--max-calls", type=int, default=0)
    ap.add_argument("--max-total-tokens", type=int, default=0)
    args = ap.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(args.log)), exist_ok=True)
    state = State(args)
    server = ThreadingHTTPServer((args.listen, args.port), ProxyHandler)
    server.daemon_threads = True
    server.state = state
    print(json.dumps({"event": "listening", "listen": args.listen, "port": args.port, "framework": args.framework, "upstream": args.upstream_base}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        state.log.close()


if __name__ == "__main__":
    main()
