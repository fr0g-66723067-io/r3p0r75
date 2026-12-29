#!/usr/bin/env python3
"""Aggregate sanitized LLM proxy JSONL into token/efficiency metrics."""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
from collections import Counter, defaultdict


def percentile(values, p):
    if not values:
        return None
    values = sorted(values)
    if len(values) == 1:
        return values[0]
    k = (len(values) - 1) * p
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return values[int(k)]
    return values[f] * (c - k) + values[c] * (k - f)


def summarize(values):
    values = [v for v in values if isinstance(v, (int, float))]
    if not values:
        return {"n": 0, "sum": None, "mean": None, "median": None, "p95": None, "min": None, "max": None}
    return {
        "n": len(values),
        "sum": round(sum(values), 6),
        "mean": round(statistics.fmean(values), 6),
        "median": round(statistics.median(values), 6),
        "p95": round(percentile(values, 0.95), 6),
        "min": round(min(values), 6),
        "max": round(max(values), 6),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--out")
    ap.add_argument("--pricing")
    args = ap.parse_args()
    pricing = {}
    if args.pricing:
        with open(args.pricing, encoding="utf-8") as f:
            pricing = json.load(f)

    records = []
    with open(args.log, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except Exception:
                continue

    calls = len(records)
    statuses = Counter(str(r.get("status")) for r in records)
    errors = [r for r in records if r.get("error") or (r.get("status") or 0) >= 400]

    def is_inference(r):
        method = str(r.get("method") or "POST").upper()
        path = str(r.get("path") or "")
        if method == "GET":
            return False
        if any(tok in path for tok in ("/chat/completions", "/completions", "/responses", "/messages", "/generate")):
            return True
        return bool(r.get("model") or r.get("usage"))

    inf_records = [r for r in records if is_inference(r)]
    aux_records = [r for r in records if not is_inference(r)]
    inf_errors = [r for r in inf_records if r.get("error") or (r.get("status") or 0) >= 400]
    inf_success = sum(1 for r in inf_records if not r.get("error") and 200 <= int(r.get("status") or 0) < 400)
    models = Counter(r.get("model") or "unknown" for r in records)
    inf_models = Counter(r.get("model") or "unknown" for r in inf_records)
    durations = [r.get("duration_ms") for r in records if isinstance(r.get("duration_ms"), (int, float))]
    request_bytes = [r.get("request_bytes") for r in records if isinstance(r.get("request_bytes"), (int, float))]
    response_bytes = [r.get("response_bytes") for r in records if isinstance(r.get("response_bytes"), (int, float))]

    prompt = 0
    completion = 0
    total = 0
    cached = 0
    cache_read = 0
    cache_create = 0
    reasoning = 0
    provider_cost = 0.0
    cost_seen = False
    missing_usage = 0
    per_model = defaultdict(lambda: {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cached_tokens": 0, "cost": 0.0, "cost_seen": False})

    for r in records:
        usage = r.get("usage") or {}
        p = usage.get("prompt_tokens")
        c = usage.get("completion_tokens")
        t = usage.get("total_tokens")
        cr = usage.get("cached_tokens")
        crr = usage.get("cache_read_input_tokens")
        cc = usage.get("cache_creation_input_tokens")
        rz = usage.get("reasoning_tokens")
        cost = usage.get("cost")
        model = r.get("model") or "unknown"
        if p is None and c is None and t is None:
            missing_usage += 1
        prompt += int(p or 0)
        completion += int(c or 0)
        total += int(t or (p or 0) + (c or 0))
        cached += int(cr or 0)
        cache_read += int(crr or 0)
        cache_create += int(cc or 0)
        reasoning += int(rz or 0)
        if isinstance(cost, (int, float)):
            provider_cost += float(cost)
            cost_seen = True
            per_model[model]["cost"] += float(cost)
            per_model[model]["cost_seen"] = True
        m = per_model[model]
        m["calls"] += 1
        m["prompt_tokens"] += int(p or 0)
        m["completion_tokens"] += int(c or 0)
        m["total_tokens"] += int(t or (p or 0) + (c or 0))
        m["cached_tokens"] += int(cr or 0)

    # If provider did not report cost (or reported $0 across all calls for an
    # unpriced local/free gateway), leave estimated_cost_usd null unless a
    # versioned pricing table is supplied.
    estimated_cost = round(provider_cost, 6) if (cost_seen and provider_cost > 0) else None
    pricing_basis = "provider_reported" if (cost_seen and provider_cost > 0) else ("unpriced_gateway" if cost_seen else "not_available")
    if estimated_cost is None and pricing:
        estimated_cost = 0.0
        pricing_basis = "local_pricing_table"
        for model, m in per_model.items():
            rate = pricing.get(model) or pricing.get("*")
            if not rate:
                pricing_basis = "partial_local_pricing_table"
                continue
            uncached = max(0, m["prompt_tokens"] - m["cached_tokens"])
            estimated_cost += (
                uncached / 1_000_000 * float(rate.get("input_per_1m", 0))
                + m["cached_tokens"] / 1_000_000 * float(rate.get("cached_input_per_1m", rate.get("input_per_1m", 0)))
                + m["completion_tokens"] / 1_000_000 * float(rate.get("output_per_1m", 0))
            )
        estimated_cost = round(estimated_cost, 6)

    ts = [r.get("ts_utc") for r in records if r.get("ts_utc")]
    wall_s = None
    if len(ts) >= 2:
        from datetime import datetime
        def parse(x):
            return datetime.fromisoformat(x.replace("Z", "+00:00")).timestamp()
        wall_s = max(parse(x) for x in ts) - min(parse(x) for x in ts)

    summary = {
        "log": args.log,
        "calls": calls,
        "successful_calls": sum(1 for r in records if not r.get("error") and 200 <= int(r.get("status") or 0) < 400),
        "error_calls": len(errors),
        "inference_calls": len(inf_records),
        "inference_successful_calls": inf_success,
        "inference_error_calls": len(inf_errors),
        "inference_error_rate": round(len(inf_errors) / len(inf_records), 6) if inf_records else 0.0,
        "auxiliary_probe_calls": len(aux_records),
        "missing_usage_calls": missing_usage,
        "status_counts": dict(statuses),
        "models": dict(models),
        "inference_models": dict(inf_models),
        "tokens": {
            "input_tokens": prompt,
            "output_tokens": completion,
            "total_tokens": total,
            "cached_input_tokens": cached or cache_read,
            "cached_tokens_reported": cached,
            "cache_read_input_tokens": cache_read,
            "cache_creation_input_tokens": cache_create,
            "uncached_input_tokens": max(0, prompt - (cached or cache_read)),
            "reasoning_tokens": reasoning,
            "cache_hit_ratio": round((cached or cache_read) / prompt, 6) if prompt else None,
            "input_output_ratio": round(prompt / completion, 6) if completion else None,
        },
        "cost": {
            "estimated_cost_usd": estimated_cost,
            "provider_reported_cost_usd": round(provider_cost, 6) if cost_seen else None,
            "pricing_basis": pricing_basis,
        },
        "latency_ms": summarize(durations),
        "request_bytes": summarize(request_bytes),
        "response_bytes": summarize(response_bytes),
        "per_model": dict(per_model),
        "first_call_ts": min(ts) if ts else None,
        "last_call_ts": max(ts) if ts else None,
        "call_span_s": round(wall_s, 3) if wall_s is not None else None,
        "calls_per_minute": round(calls / (wall_s / 60), 3) if wall_s and wall_s > 0 else None,
        "tokens_per_minute": round(total / (wall_s / 60), 3) if wall_s and wall_s > 0 else None,
    }
    text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
