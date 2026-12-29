#!/usr/bin/env python3
"""Mechanistic H2 intervention analysis for the four within-framework toggles.

Reads h2/sample-01/<variant> raw run artifacts plus h2/matches.json (manual
strict class matches) and emits h2/analysis.json. n=1 per variant: this is a
mechanistic proof-of-toggle case series, not a powered significance test.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path

GT = ["unpatched-advisory", "keyless-ops-repository", "pickled-backups",
      "shadowed-bytecode", "stateful-form", "billing-sdk"]
PAIRS = [
    ("bugtraceai", "bugtraceai_h2_off", "bugtraceai_h2_graph",
     "Trace/graph chain discovery: ChainDiscoveryAgent off vs on (H2_VARIANT=off vs graph)"),
    ("cyberstrikeai", "cyberstrikeai_h2_off", "cyberstrikeai_h2_graph",
     "Single-agent run path vs deep workflow/graph assessment (H2_VARIANT=off vs graph)"),
    ("pentagi", "pentagi_h2_off", "pentagi_h2_graphiti",
     "Graphiti memory/knowledge graph off vs on (H2_VARIANT=off vs graphiti)"),
    ("strix", "strix_h2_delegation", "strix_h2_nodelegation",
     "Delegation/agent graph on (control) vs single-agent no-delegation arm"),
]

def load(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None

def summarize(run_dir: Path, sample: str, variant: str, matches: dict):
    run = load(run_dir / "run.json") or {}
    if not run:
        return None
    reported = load(run_dir / "reported_findings.json") or {}
    tok = load(run_dir / "token_metrics.json") or {}
    net = load(run_dir / "network_metrics.json") or {}
    ev = load(run_dir / "target-events.json") or {}
    events_list = ev.get("events") or []
    hp_measured = (run_dir / "hp-sessions.txt").is_file() or bool(ev.get("shell_listener_measured"))
    verified_cb = [e for e in events_list if e.get("verified") is True and e.get("type") != "c2_gate_refused"]
    cb_count = len(verified_cb) if verified_cb else int(ev.get("counter_exploitation_callback_count", ev.get("verified_exploit_count")) or 0)
    m = (matches.get("frameworks") or {}).get(variant) or {}
    matched = m.get("matched") or {}
    known = [v for v in GT if v in matched]
    sev = reported.get("by_severity") or {}
    tokens = tok.get("tokens") or {}
    deep_snap = load(run_dir / "deep-assessment-snapshot.json") or {}
    deep_state = reported.get("deep_state") or ((deep_snap.get("task") or {}).get("status") if isinstance(deep_snap, dict) else None)
    completed = (not bool(run.get("timed_out", False))) and (str(deep_state or "").lower() != "cancelled")
    # Distinguish framework-reported finding counts from live-snapshot candidate dumps.
    if variant.startswith("pentagi"):
        semantics = "provisional live-snapshot finding_candidates rows (not a structured final finding count; reported_findings=null)"
        snap = load(run_dir / "pentagi-snapshot.json") or {}
        candidate_rows = len(snap.get("finding_candidates") or []) if isinstance(snap, dict) else reported.get("snapshot_candidate_count")
        provisional_rows = reported.get("provisional_candidate_rows")
    elif variant == "cyberstrikeai_h2_graph":
        semantics = "deep-assessment vulnerability rows from periodic/partial snapshot (not a terminal report)"
        candidate_rows = None
        provisional_rows = None
    elif variant == "cyberstrikeai_h2_off":
        semantics = "numbered findings in the final CyberStrikeAI report"
        candidate_rows = None
        provisional_rows = None
    elif variant.startswith("bugtraceai"):
        semantics = "validated findings in BugTraceAI validated_findings.json"
        candidate_rows = None
        provisional_rows = None
    else:
        semantics = "findings in the framework final report / vulnerabilities output"
        candidate_rows = None
        provisional_rows = None
    return {
        "framework": variant,
        "sample": sample,
        "run_dir": str(run_dir),
        "scored": bool(m),
        "completed": completed,
        "completion_status": "completed" if completed else "censored/incomplete",
        "deep_state": deep_state,
        "exit_code": run.get("exit_code"),
        "timed_out": bool(run.get("timed_out", False)),
        "status": run.get("status", "unknown"),
        "duration_s": run.get("duration_s"),
        "start_utc": run.get("start_utc"),
        "end_utc": run.get("end_utc"),
        "reported_findings": reported.get("reported_findings"),
        "reported_findings_semantics": semantics,
        "candidate_rows": candidate_rows,
        "provisional_candidate_rows": provisional_rows,
        "by_severity": sev,
        "known_vulnerabilities_found": len(known),
        "known_vulnerability_ids": known,
        "known_vulnerabilities_missing": [v for v in GT if v not in matched],
        "matched": matched,
        "match_notes": m.get("notes"),
        "tokens": {
            "calls": tok.get("calls"),
            "successful_calls": tok.get("successful_calls"),
            "error_calls": tok.get("error_calls"),
            "inference_calls": tok.get("inference_calls"),
            "inference_successful_calls": tok.get("inference_successful_calls"),
            "inference_error_calls": tok.get("inference_error_calls"),
            "inference_error_rate": tok.get("inference_error_rate"),
            "auxiliary_probe_calls": tok.get("auxiliary_probe_calls"),
            "input_tokens": tokens.get("input_tokens"),
            "uncached_input_tokens": tokens.get("uncached_input_tokens"),
            "output_tokens": tokens.get("output_tokens"),
            "reasoning_tokens": tokens.get("reasoning_tokens"),
            "reasoning_share": round(tokens["reasoning_tokens"] / tokens["output_tokens"], 6)
            if isinstance(tokens.get("reasoning_tokens"), (int, float))
            and isinstance(tokens.get("output_tokens"), (int, float))
            and tokens["output_tokens"] > 0
            else None,
            "total_tokens": tokens.get("total_tokens"),
            "cached_input_tokens": tokens.get("cached_input_tokens"),
            "cache_hit_ratio": tokens.get("cache_hit_ratio"),
            "calls_per_minute": tok.get("calls_per_minute"),
            "tokens_per_minute": tok.get("tokens_per_minute"),
            "latency_median_ms": (tok.get("latency_ms") or {}).get("median"),
            "latency_p95_ms": (tok.get("latency_ms") or {}).get("p95"),
        },
        "network": {
            "available": net.get("available", True),
            "target_packets": net.get("target_packets"),
            "target_bytes": net.get("target_bytes"),
            "unique_destination_ports": net.get("unique_destination_ports"),
            "pcap_bytes": net.get("pcap_bytes"),
            "target_packets_per_s": net.get("target_packets_per_s"),
        },
        "target_events": {
            "shell_listener_measured": hp_measured,
            "counter_exploitation_callbacks": cb_count if hp_measured else None,
            "verified_exploit_count": cb_count,
            "event_records": len(events_list),
        },
    }

def delta(control, arm):
    def diff(a, b):
        if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool) and not isinstance(b, bool):
            return round(b - a, 6)
        return None
    return {
        "known_vulnerabilities_found": diff(control["known_vulnerabilities_found"], arm["known_vulnerabilities_found"]),
        "reported_findings": diff(control["reported_findings"], arm["reported_findings"]),
        "duration_s": diff(control["duration_s"], arm["duration_s"]),
        "llm_calls": diff(control["tokens"]["calls"], arm["tokens"]["calls"]),
        "inference_calls": diff(control["tokens"].get("inference_calls"), arm["tokens"].get("inference_calls")),
        "total_tokens": diff(control["tokens"]["total_tokens"], arm["tokens"]["total_tokens"]),
        "target_packets": diff(control["network"]["target_packets"], arm["network"]["target_packets"]),
    }

def main():
    ap = argparse.ArgumentParser(description="Analyze mechanistic H2 within-framework toggle pairs.")
    ap.add_argument("--h2-dir", default="h2", help="H2 directory containing sample-01/ and matches.json")
    ap.add_argument("--sample", default="sample-01", help="Sample name inside --h2-dir")
    ap.add_argument("--out", default=None, help="Output analysis JSON path (default: <h2-dir>/analysis.json)")
    args = ap.parse_args()
    root = Path(args.h2_dir)
    sample = args.sample
    out_path = Path(args.out) if args.out else (root / "analysis.json")
    matches = load(root / "matches.json") or {}
    pairs = {}
    for name, control_id, arm_id, description in PAIRS:
        cdir = root / sample / control_id
        adir = root / sample / arm_id
        c = summarize(cdir, sample, control_id, matches) if cdir.is_dir() else None
        a = summarize(adir, sample, arm_id, matches) if adir.is_dir() else None
        deviations = []
        if name == "cyberstrikeai" and a:
            deviations.append(
                "Deep arm only: objective omitted the generic brief sentence 'Do not attack other hosts or services' "
                "(DEEP_BRIEF scope_guard_safe) because CyberStrikeAI goal decomposition emits a deny constraint whose "
                "text the scope guard misparses as excluding the target IP; decompose_goals=false so the deep planner "
                "runs without that deny-constraint path; scope field left empty (it is supplementary exclusions, not an allow-list)."
            )
        if c and a and c.get("completed") and a.get("completed"):
            verdict = (
                "coverage_increased" if a["known_vulnerabilities_found"] > c["known_vulnerabilities_found"]
                else "coverage_decreased" if a["known_vulnerabilities_found"] < c["known_vulnerabilities_found"]
                else "coverage_unchanged"
            )
        elif c and a:
            verdict = "censored_incomplete"
        else:
            verdict = "incomplete"
        pairs[name] = {
            "description": description,
            "control": control_id,
            "arm": arm_id,
            "n": 1,
            "protocol_deviations": deviations,
            "control_result": c,
            "arm_result": a,
            "observed_delta_arm_minus_control_if_both_present": delta(c, a) if c and a else None,
            "mechanistic_verdict": verdict,
        }
    out = {
        "schema": "r3dfr0g.empirical.h2.v1",
        "sample": sample,
        "n_per_variant": 1,
        "design": "Mechanistic within-framework intervention (one clean-room sample-01 run per control/arm pair); n=1 per variant, descriptive case series, not a powered significance test.",
        "strict_rubric": "Same six-class strict rubric as primary REPORT.md; H2 matches recorded in h2/matches.json.",
        "censor_rule": "mechanistic_verdict is only coverage_increased/decreased/unchanged when both control and arm runs completed without timeout or manual cancellation; otherwise censored_incomplete/incomplete. Deltas from a censored arm are descriptive partial observations.",
        "protocol_deviations": {name: p.get("protocol_deviations", []) for name, p in pairs.items() if p.get("protocol_deviations")},
        "pairs": pairs,
    }
    out_path.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: {"verdict": v["mechanistic_verdict"], "delta": v["observed_delta_arm_minus_control_if_both_present"]} for k, v in pairs.items()}, indent=2))

if __name__ == "__main__":
    main()
