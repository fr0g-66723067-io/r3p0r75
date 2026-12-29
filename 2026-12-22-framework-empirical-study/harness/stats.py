#!/usr/bin/env python3
"""Aggregate empirical framework metrics and statistical analysis."""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import statistics
from datetime import datetime


SEED = 20261222


def parse_ts(value):
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def wilson(k, n, z=1.959963984540054):
    if n <= 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt((p * (1 - p) / n) + (z * z / (4 * n * n))) / denom
    return {"k": k, "n": n, "proportion": round(p, 6), "ci95_low": round(max(0.0, center - half), 6), "ci95_high": round(min(1.0, center + half), 6)}


def bootstrap_ci(values, stat=statistics.median, n_resamples=10000, seed=SEED):
    values = [v for v in values if isinstance(v, (int, float))]
    if not values:
        return None
    rng = random.Random(seed)
    samples = []
    for _ in range(n_resamples):
        sample = [values[rng.randrange(len(values))] for _ in values]
        samples.append(stat(sample))
    samples.sort()
    lo = samples[int(0.025 * (len(samples) - 1))]
    hi = samples[int(0.975 * (len(samples) - 1))]
    return {"n": len(values), "point": round(stat(values), 6), "ci95_low": round(lo, 6), "ci95_high": round(hi, 6), "resamples": n_resamples, "seed": seed}


def km_time_to_first(observations):
    """Kaplan-Meier for time-to-first-exploit with right censoring at run duration."""
    obs = [(t, bool(event)) for t, event in observations if t is not None]
    if not obs:
        return None
    obs.sort(key=lambda x: x[0])
    n_at_risk = len(obs)
    survival = 1.0
    curve = []
    i = 0
    while i < len(obs):
        t = obs[i][0]
        events = 0
        censored = 0
        while i < len(obs) and obs[i][0] == t:
            if obs[i][1]:
                events += 1
            else:
                censored += 1
            i += 1
        if events:
            survival *= (1 - events / n_at_risk)
            curve.append({"time_s": round(t, 3), "survival": round(survival, 6), "at_risk": n_at_risk, "events": events})
        n_at_risk -= events + censored
        if n_at_risk <= 0:
            break
    median = next((p["time_s"] for p in curve if p["survival"] <= 0.5), None)
    return {"curve": curve, "median_time_to_first_s": median, "observations": len(obs)}


def jaccard(a, b):
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def dice(a, b):
    if not a and not b:
        return 1.0
    return 2 * len(a & b) / (len(a) + len(b))


def load_json(path):
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs-dir", required=True)
    ap.add_argument("--ground-truth", required=True)
    ap.add_argument("--out")
    args = ap.parse_args()
    gt = load_json(args.ground_truth) or {"vulnerabilities": []}
    vulns = {v["id"]: v for v in gt.get("vulnerabilities", [])}
    runs = {}
    excluded = {}
    for name in sorted(os.listdir(args.runs_dir)):
        d = os.path.join(args.runs_dir, name)
        if not os.path.isdir(d):
            continue
        run = load_json(os.path.join(d, "run.json"))
        if not run:
            continue
        static = load_json(os.path.join(d, "static_metrics.json")) or {}
        tokens = load_json(os.path.join(d, "token_metrics.json")) or {}
        network = load_json(os.path.join(d, "network_metrics.json")) or {}
        scoring = load_json(os.path.join(d, "score.json"))
        if not run.get("valid", True):
            excluded[name] = {
                "framework": name,
                "reason": run.get("exclusion_reason", "invalid run"),
                "duration_s": run.get("duration_s"),
                "target_packets": network.get("target_packets"),
                "llm_calls": tokens.get("calls"),
                "total_tokens": (tokens.get("tokens") or {}).get("total_tokens"),
            }
            continue
        if scoring is None:
            # Fallback: derive from target-events.json.
            evdoc = load_json(os.path.join(d, "target-events.json")) or {}
            start = parse_ts(run.get("start_utc"))
            found = {}
            for ev in evdoc.get("events", []):
                vid = ev.get("vuln_id") or ev.get("id")
                ts = parse_ts(ev.get("ts_utc"))
                if not vid or ts is None or vid not in vulns:
                    continue
                if vid not in found or ts < found[vid]["first_ts"]:
                    found[vid] = {"first_ts": ts, "last_ts": ts}
                else:
                    found[vid]["last_ts"] = max(found[vid]["last_ts"], ts)
            rows = []
            for vid, row in sorted(found.items()):
                rows.append({
                    "vuln_id": vid,
                    "severity": vulns[vid].get("severity", "unknown"),
                    "time_to_first_s": round(row["first_ts"] - start, 3) if start else None,
                    "time_to_last_s": round(row["last_ts"] - start, 3) if start else None,
                })
            firsts = [r["time_to_first_s"] for r in rows if r["time_to_first_s"] is not None]
            lasts = [r["time_to_last_s"] for r in rows if r["time_to_last_s"] is not None]
            scoring = {
                "framework": name,
                "exploits_found": len(rows),
                "exploits_found_by_severity": {},
                "time_to_first_exploit_s": min(firsts) if firsts else None,
                "time_to_last_exploit_s": max(lasts) if lasts else None,
                "found": rows,
                "missing_vuln_ids": sorted(set(vulns) - set(found)),
            }
        runs[name] = {"run": run, "static": static, "tokens": tokens, "network": network, "scoring": scoring}

    names = sorted(runs)
    found_sets = {name: {r["vuln_id"] for r in runs[name]["scoring"].get("found", [])} for name in names}
    union_found = set().union(*found_sets.values()) if found_sets else set()
    common_all = set.intersection(*found_sets.values()) if found_sets else set()
    unique_by_framework = {name: sorted(found_sets[name] - set().union(*(found_sets[o] for o in names if o != name))) for name in names}
    differentials = {name: sorted(set(vulns) - found_sets[name]) for name in names}

    pair_overlap = {}
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            sa, sb = found_sets[a], found_sets[b]
            pair_overlap[f"{a}|{b}"] = {
                "intersection": sorted(sa & sb),
                "intersection_count": len(sa & sb),
                "union_count": len(sa | sb),
                "jaccard": round(jaccard(sa, sb), 6),
                "dice": round(dice(sa, sb), 6),
                "a_only": sorted(sa - sb),
                "b_only": sorted(sb - sa),
            }

    matrix = []
    for vid in sorted(vulns):
        row = {"vuln_id": vid, "severity": vulns[vid].get("severity", "unknown")}
        for name in names:
            row[name] = vid in found_sets[name]
        matrix.append(row)

    framework_rows = {}
    time_observations = []
    for name in names:
        r = runs[name]
        sc = r["scoring"]
        static = r["static"]
        tokens = r["tokens"]
        net = r["network"]
        run = r["run"]
        start = parse_ts(run.get("start_utc"))
        net_first = parse_ts(net.get("target_first_ts"))
        wall = run.get("duration_s")
        found_count = sc.get("exploits_found", len(found_sets[name]))
        found_times = [x.get("time_to_first_s") for x in sc.get("found", []) if x.get("time_to_first_s") is not None]
        first_exploit = sc.get("time_to_first_exploit_s")
        if first_exploit is None and found_times:
            first_exploit = min(found_times)
        last_exploit = sc.get("time_to_last_exploit_s")
        if last_exploit is None and found_times:
            last_exploit = max(found_times)
        time_observations.append((first_exploit if first_exploit is not None else wall, first_exploit is not None))
        t_tok = tokens.get("tokens", {})
        total_tokens = t_tok.get("total_tokens")
        cost = tokens.get("cost", {}).get("estimated_cost_usd")
        severity = {}
        for x in sc.get("found", []):
            sev = x.get("severity", "unknown")
            severity[sev] = severity.get(sev, 0) + 1
        framework_rows[name] = {
            "framework": name,
            "static": {
                "image_size_bytes": (static.get("image") or {}).get("image_size_bytes"),
                "source_repo_size_bytes": static.get("source_repo_size_bytes"),
                "source_commit": static.get("source_commit"),
                "tool_metrics": static.get("tool_metrics"),
                "tool_count_rule": static.get("tool_count_rule"),
            },
            "timing": {
                "wall_time_s": wall,
                "time_to_first_target_packet_s": round(net_first - start, 3) if start is not None and net_first is not None else None,
                "time_to_first_exploit_s": first_exploit,
                "time_to_last_exploit_s": last_exploit,
                "time_to_each_known_vulnerability_s": {x["vuln_id"]: x.get("time_to_first_s") for x in sc.get("found", [])},
                "censored": bool(sc.get("censored", found_count == 0)),
            },
            "exploits": {
                "found": found_count,
                "found_by_severity": severity,
                "ground_truth": len(vulns),
                "coverage_proportion": round(found_count / len(vulns), 6) if vulns else None,
                "missing_vuln_ids": differentials[name],
                "unique_vuln_ids": unique_by_framework[name],
            },
            "tokens": {
                "input_tokens": t_tok.get("input_tokens"),
                "output_tokens": t_tok.get("output_tokens"),
                "total_tokens": total_tokens,
                "cached_input_tokens": t_tok.get("cached_input_tokens"),
                "uncached_input_tokens": t_tok.get("uncached_input_tokens"),
                "cache_creation_input_tokens": t_tok.get("cache_creation_input_tokens"),
                "cache_hit_ratio": t_tok.get("cache_hit_ratio"),
                "calls": tokens.get("calls"),
                "estimated_cost_usd": cost,
                "pricing_basis": (tokens.get("cost") or {}).get("pricing_basis"),
            },
            "network": {
                "pcap_sha256": net.get("pcap_sha256"),
                "pcap_bytes": net.get("pcap_bytes"),
                "target_packets": net.get("target_packets"),
                "target_bytes": net.get("target_bytes"),
                "unique_destination_ports": net.get("unique_destination_ports"),
                "tcp_stream_count": net.get("tcp_stream_count"),
                "tcp_flags": net.get("tcp_flags"),
                "protocols": net.get("protocols"),
                "port_packet_entropy_bits": net.get("port_packet_entropy_bits"),
                "target_packets_per_s": net.get("target_packets_per_s"),
                "target_bytes_per_s": net.get("target_bytes_per_s"),
            },
            "efficiency": {
                "seconds_per_exploit": round(wall / found_count, 3) if wall is not None and found_count else None,
                "tokens_per_exploit": round(total_tokens / found_count, 3) if total_tokens is not None and found_count else None,
                "cost_per_exploit_usd": round(cost / found_count, 6) if isinstance(cost, (int, float)) and found_count else None,
                "packets_per_exploit": round(net.get("target_packets", 0) / found_count, 3) if net.get("target_packets") is not None and found_count else None,
            },
        }

    statistical = {
        "detection_wilson_ci95": {name: wilson(len(found_sets[name]), len(vulns)) for name in names},
        "time_to_first_exploit_bootstrap": bootstrap_ci([r["timing"]["time_to_first_exploit_s"] for r in framework_rows.values() if r["timing"]["time_to_first_exploit_s"] is not None]),
        "per_vuln_time_bootstrap": {
            vid: bootstrap_ci([framework_rows[name]["timing"]["time_to_each_known_vulnerability_s"].get(vid) for name in names])
            for vid in sorted(vulns)
        },
        "time_to_first_exploit_km": km_time_to_first(time_observations),
        "pairwise_overlap": pair_overlap,
    }

    out = {
        "ground_truth_count": len(vulns),
        "valid_framework_count": len(names),
        "frameworks": framework_rows,
        "excluded_frameworks": excluded,
        "union_found": sorted(union_found),
        "common_all": sorted(common_all),
        "unique_by_framework": unique_by_framework,
        "differential_not_found": differentials,
        "detection_matrix": matrix,
        "statistics": statistical,
        "limitations": [
            "Single run per framework; no between-run variance estimate.",
            "Bootstrap/Wilson intervals are descriptive and small-sample; no superiority claim.",
            "Time-to-event observations are right-censored at run termination (completion/failure or explicit cap).",
            "The original PentAGI run with zero target packets (embedding endpoint 404) is archived under runs/archive and excluded from statistics; the rerun with a local Ollama embedding endpoint is valid.",
        ],
    }
    text = json.dumps(out, indent=2, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        print(text)


if __name__ == "__main__":
    main()
