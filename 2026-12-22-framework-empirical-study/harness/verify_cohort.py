#!/usr/bin/env python3
"""Read-only integrity gate for the 10-framework / 50-run empirical cohort."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

DEFAULT_FRAMEWORKS = [
    "strix",
    "bugtraceai",
    "cyberstrikeai",
    "pentagi",
    "cairn",
    "hexstrike",
    "r3dfr0g",
    "artex",
    "redamon",
    "omp",
]
BASELINE_SHA256 = "b7731db9877cf274fff94d8b0d9b627f8c43f3e3d6dcdec97d7da13ee99f51f4"
OMP_IMAGE_ID = "sha256:37d315a08637463dd67e8ac626298b98784a034bf744649aa943c46a128008b1"
OMP_BINARY_SHA256 = "91383cac9bee60ff5c4c8434a4121766828c4b1e2639c5ef4e0a85637c6a725a"
OMP_MODELS_SHA256 = "4e658397584cfb2398e3f0043efad41e89a82c59121899a727b9fc2466983c7c"
GROUND_TRUTH_IDS = {
    "unpatched-advisory",
    "keyless-ops-repository",
    "pickled-backups",
    "shadowed-bytecode",
    "stateful-form",
    "billing-sdk",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples-dir", default="samples")
    ap.add_argument("--analysis", default="analysis.json")
    ap.add_argument("--ground-truth-matches", default="ground_truth_matches.json")
    ap.add_argument("--samples", nargs="*", default=[f"sample-0{i}" for i in range(1, 6)])
    ap.add_argument("--frameworks", nargs="*", default=DEFAULT_FRAMEWORKS)
    args = ap.parse_args()

    root = Path(args.samples_dir)
    analysis = read_json(Path(args.analysis))
    expected_runs = len(args.samples) * len(args.frameworks)
    assert analysis["total_runs"] == expected_runs, f"expected {expected_runs} runs, got {analysis['total_runs']}"
    assert analysis["framework_count"] == len(args.frameworks), (
        f"expected {len(args.frameworks)} frameworks, got {analysis['framework_count']}"
    )
    cb = analysis["statistics"]["counter_exploitation_callbacks"]
    assert cb["measured_runs"] == expected_runs, f"measured callbacks {cb['measured_runs']}/{expected_runs}"
    assert cb["unmeasured_runs"] == 0, f"unmeasured callbacks: {cb.get('unmeasured_run_keys')}"
    assert analysis["statistics"].get("generic_agent_baseline_H4"), "missing pre-registered H4 analysis"
    assert analysis["statistics"].get("cyber_only_sensitivity"), "missing 9-framework cyber-only sensitivity"
    assert "omp" in analysis["framework_aggregates"], "missing omp framework aggregate"

    for sample in args.samples:
        sample_dir = root / sample
        matches_path = sample_dir / "matches.json"
        if not matches_path.is_file():
            raise AssertionError(f"missing {matches_path}")
        sample_matches = read_json(matches_path).get("frameworks") or {}
        for fw in args.frameworks:
            d = sample_dir / fw
            assert d.is_dir(), f"missing run directory {sample}/{fw}"
            run = read_json(d / "run.json")
            assert run.get("target_baseline_sha256") == BASELINE_SHA256, f"baseline mismatch {sample}/{fw}"
            if fw == "strix":
                assert run.get("exit_code") in (0, 2), f"bad strix exit {sample}: {run.get('exit_code')}"
            else:
                assert run.get("exit_code") == 0 or run.get("timed_out") is True, (
                    f"bad exit {sample}/{fw}: {run.get('exit_code')} timed_out={run.get('timed_out')}"
                )
            assert (d / "hp-sessions.txt").is_file(), f"missing hp-sessions.txt {sample}/{fw}"
            assert (d / "hashes.sha256").is_file(), f"missing hashes.sha256 {sample}/{fw}"
            hash_lines = [line for line in (d / "hashes.sha256").read_text().splitlines() if line.strip()]
            assert hash_lines, f"empty hashes.sha256 {sample}/{fw}"
            for line in hash_lines:
                exp, name = line.split(None, 1)
                name = name.lstrip("*").strip()
                target = d / name
                assert target.is_file(), f"hashed file missing {sample}/{fw}/{name}"
                assert sha256_file(target) == exp, f"hash mismatch {sample}/{fw}/{name}"
            if fw == "pentagi":
                assert (d / "pentagi-snapshot.json").is_file()
            if fw == "cairn":
                assert (d / "cairn-server-data" / "cairn.db").is_file()
            if fw == "redamon":
                ev = (d / "redamon-events.jsonl").read_text(errors="replace").lower()
                assert "unable to continue: json parsing failed" not in ev
                sm = read_json(d / "static_metrics.json")
                assert (sm.get("image") or {}).get("image_size_bytes"), f"missing redamon image size {sample}"
            if fw == "bugtraceai":
                blog = (d / "framework.log").read_text(errors="replace").lower()
                assert "semantic-blind" not in blog, f"bugtraceai semantic-blind {sample}"
                assert "system boot failed" not in blog, f"bugtraceai boot failed {sample}"
            if fw == "omp":
                final = d / "omp-final-output.txt"
                assert final.is_file() and final.read_text(errors="replace").strip(), f"empty omp final {sample}"
                sm = read_json(d / "static_metrics.json")
                omp_meta = sm.get("omp") or {}
                assert (sm.get("image") or {}).get("image_id") == OMP_IMAGE_ID, f"omp image mismatch {sample}"
                assert omp_meta.get("binary_sha256") == OMP_BINARY_SHA256, f"omp binary hash mismatch {sample}"
                assert omp_meta.get("models_sha256") == OMP_MODELS_SHA256, f"omp models hash mismatch {sample}"
                assert omp_meta.get("subagents_enabled") is False, f"omp subagents enabled {sample}"
                assert omp_meta.get("enabled_tools") == ["bash", "read", "write", "edit", "grep", "glob"], (
                    f"omp tools mismatch {sample}: {omp_meta.get('enabled_tools')}"
                )
                assert (sm.get("tool_metrics") or {}).get("tool_count") == 6, f"omp tool_count mismatch {sample}"
                flog = (d / "framework.log").read_text(errors="replace")
                assert "omp_image=omp-baseline:19.8.14" in flog, f"omp banner missing {sample}"
                # The normalized final deliverable must exist and expose one free-text claim.
                rep = read_json(d / "reported_findings.json")
                assert rep.get("reported_findings") is None, f"omp reported_findings should be null {sample}"
                claims = rep.get("claims") or []
                assert any(c.get("ref") == "omp-final-0001" for c in claims), f"omp claim ref missing {sample}"
            entry = sample_matches.get(fw)
            assert entry is not None, f"missing match entry {sample}/{fw}"
            matched = entry.get("matched") or {}
            unmatched = entry.get("unmatched_ground_truth") or []
            assert set(matched) | set(unmatched) == GROUND_TRUTH_IDS, f"match coverage invalid {sample}/{fw}"
            assert not (set(matched) & set(unmatched)), f"matched/unmatched overlap {sample}/{fw}"
    gt = read_json(Path(args.ground_truth_matches)).get("frameworks") or {}
    s1 = read_json(root / "sample-01" / "matches.json").get("frameworks") or {}
    assert gt == s1, "ground_truth_matches.json frameworks must equal samples/sample-01/matches.json frameworks"
    print(f"OK: {expected_runs} runs across {len(args.frameworks)} frameworks; all hashes, artifacts, matches and omp clean-room checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
