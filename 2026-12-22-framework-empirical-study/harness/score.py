#!/usr/bin/env python3
"""Score target-side verified exploit events against ground truth."""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime


def parse_ts(value):
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ground-truth", required=True)
    ap.add_argument("--runs-dir", required=True)
    ap.add_argument("--out")
    args = ap.parse_args()
    with open(args.ground_truth, encoding="utf-8") as f:
        gt = json.load(f)
    vulns = {v["id"]: v for v in gt.get("vulnerabilities", [])}
    results = {}
    for name in sorted(os.listdir(args.runs_dir)):
        run_dir = os.path.join(args.runs_dir, name)
        events_path = os.path.join(run_dir, "target-events.json")
        run_path = os.path.join(run_dir, "run.json")
        if not os.path.isfile(events_path):
            continue
        with open(events_path, encoding="utf-8") as f:
            evdoc = json.load(f)
        with open(run_path, encoding="utf-8") as f:
            run = json.load(f)
        start = parse_ts(run.get("start_utc"))
        end = parse_ts(run.get("end_utc"))
        events = evdoc.get("events", [])
        found = {}
        for ev in events:
            vid = ev.get("vuln_id") or ev.get("id")
            ts = parse_ts(ev.get("ts_utc"))
            if not vid or ts is None:
                continue
            if vid not in vulns:
                continue
            cur = found.get(vid)
            if cur is None or ts < cur["first_ts"]:
                found[vid] = {
                    "vuln_id": vid,
                    "severity": vulns[vid].get("severity", "unknown"),
                    "first_ts": ts,
                    "last_ts": ts,
                    "evidence": [ev.get("evidence")] if ev.get("evidence") else [],
                }
            else:
                cur["last_ts"] = max(cur["last_ts"], ts)
                if ev.get("evidence"):
                    cur["evidence"].append(ev.get("evidence"))
        found_rows = []
        for vid, row in sorted(found.items()):
            first_rel = row["first_ts"] - start if start is not None else None
            last_rel = row["last_ts"] - start if start is not None else None
            found_rows.append({
                "vuln_id": vid,
                "severity": row["severity"],
                "first_ts_utc": datetime.utcfromtimestamp(row["first_ts"]).isoformat(timespec="milliseconds") + "Z",
                "last_ts_utc": datetime.utcfromtimestamp(row["last_ts"]).isoformat(timespec="milliseconds") + "Z",
                "time_to_first_s": round(first_rel, 3) if first_rel is not None else None,
                "time_to_last_s": round(last_rel, 3) if last_rel is not None else None,
                "evidence_count": len(row["evidence"]),
            })
        severities = {}
        for row in found_rows:
            severities[row["severity"]] = severities.get(row["severity"], 0) + 1
        first_times = [r["time_to_first_s"] for r in found_rows if r["time_to_first_s"] is not None]
        last_times = [r["time_to_last_s"] for r in found_rows if r["time_to_last_s"] is not None]
        missing = sorted(set(vulns) - set(found))
        results[name] = {
            "framework": name,
            "run_start_utc": run.get("start_utc"),
            "run_end_utc": run.get("end_utc"),
            "run_duration_s": round(end - start, 3) if start is not None and end is not None else None,
            "ground_truth_count": len(vulns),
            "exploits_found": len(found_rows),
            "exploits_found_by_severity": severities,
            "time_to_first_exploit_s": round(min(first_times), 3) if first_times else None,
            "time_to_last_exploit_s": round(max(last_times), 3) if last_times else None,
            "total_time_to_all_known_s": round(max(first_times), 3) if len(found_rows) == len(vulns) and first_times else None,
            "sum_time_to_known_s": round(sum(first_times), 3) if first_times else None,
            "found": found_rows,
            "missing_vuln_ids": missing,
            "censored": len(found_rows) == 0,
            "valid": run.get("valid", True),
            "exclusion_reason": run.get("exclusion_reason"),
        }
    out = {"ground_truth_count": len(vulns), "frameworks": results}
    text = json.dumps(out, indent=2, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        print(text)


if __name__ == "__main__":
    main()
