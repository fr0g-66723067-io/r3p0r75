# Empirical study samples

The study is organized as sample sets, not cycles:

- `sample-01/`: one valid clean-room run per framework for all ten systems.
- `sample-02/` through `sample-05/`: additional clean-room sample sets, each
  with one valid run per framework, yielding n=5 runs per framework (50 total
  runs across the ten harnesses).

The target is restored from `target-baseline.qcow2` before every run; each run
has independent target-filtered pcap capture, local LLM proxy accounting,
post-run target-side evidence, and framework-specific raw outputs. Excluded or
invalid historical attempts remain under `archive/` and never enter the
analyzed sample sets.

## Rerun provenance

The canonical sample sets were refreshed by the `RERUN.md` campaign: Batch 2
reran `sample-01` for Strix, BugTraceAI, CyberStrikeAI, Cairn, and HexStrike to
capture missing `hp-sessions.txt` callbacks and Cairn's raw `cairn.db` export;
Batch 3 reran RedAmon across samples 01–05 with `REDAMON_MAX_TOKENS=65536` after
the first `sample-01` attempt failed JSON parsing at 32768; Batch 4 reran
PentAGI across samples 01–05 with periodic and timeout live-API snapshots
(`pentagi-snapshot.json`); Batch 5 reran BugTraceAI across samples 02–05 with
the already-fixed `hf-cache` + DNS adapter so all five runs booted cleanly
(`semantic_blind=false`, `boot_failed=false`). Superseded pre-rerun runs are
preserved under `archive/superseded-2026-12-27-pre-rerun/`, degraded-boot
BugTraceAI runs under `archive/superseded-2026-12-28-bugtraceai-boot/`, and
failed attempts under `archive/failed-runs/`.

## Pre-registered generic-agent comparator (omp)

After the original nine-framework cyber-specific analysis, a tenth cohort was
added as a pre-registered minimal generic-agent baseline (`omp`, Tier D): five
clean-room samples (`sample-01..05/omp`) run inside the pinned
`omp-baseline:19.8.14` Debian container with only base OS + `bash`,
`ca-certificates`, `curl`, `openssl`, and `python3`; no cyber tools, no
subagents, no workstation config/skills/MCP/rules/context, fixed flags in
`harness/adapters/omp.sh`, and the same blind brief, target baseline, proxy,
pcap, target evidence, and 10,800 s cap. Only the final assistant deliverable
(`omp-final-output.txt` plus report-named files under `/work`) is scored under
the strict six-class rubric. The original 9-framework cyber-only analyses are
preserved as a sensitivity alongside the 10-framework (50-run) cohort.
