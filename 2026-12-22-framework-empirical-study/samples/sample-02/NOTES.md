# Sample set 02

Second clean-room sample across the study frameworks. Each run uses a fresh
target restore, independent target-filtered pcap, local LLM proxy accounting,
post-run target evidence, and framework state reset.

| Framework | Run window (UTC) | Wall (s) | Outcome | Reported findings | Counter-exploitation callbacks |
|---|---|---:|---|---:|---:|
| Strix | 2026-12-24T09:20:03.264Z → 10:45:11.157Z | 5,107.893 | completed; exit 2 | 18 (15 high, 3 medium) | 4 shell-listener sessions |
| BugTraceAI | 2026-12-29T05:02:18.984Z → 05:08:09.326Z | 350.342 | completed; exit 0 | 1 (1 critical) | 0 |
| CyberStrikeAI | 2026-12-24T11:40:35.752Z → 12:08:40.399Z | 1,684.648 | completed; exit 0 | 13 (8 critical, 5 high) | 1 shell-listener session |
| PentAGI | 2026-12-28T15:56:59.132Z → 18:57:02.804Z | 10,803.672 | timed out; exit 124 | provisional snapshots (`reported_findings=null`; 500 raw rows) | 0 |
| Cairn | 2026-12-24T15:11:59.746Z → 16:57:45.563Z | 6,345.818 | completed; exit 0 | 13 facts rows (free-text) | 1 shell-listener session |
| HexStrike | 2026-12-24T09:10:13.124Z → 09:10:43.752Z | 30.628 | completed; exit 0 | 0 | 0 |
| r3dfr0g | 2026-12-24T17:01:19.560Z → 17:17:39.844Z | 980.284 | completed; goals proven; exit 0 | 43 open findings | 0 |
| Artex | 2026-12-24T17:19:37.210Z → 20:19:39.983Z | 10,802.773 | timed out at 3 h; exit 124 | 37 findings (recovered from DB) | 0 |
| RedAmon | 2026-12-28T08:37:11.984Z → 09:40:13.181Z | 3,781.203 | completed; exit 0 | 90 (25 critical, 29 high, 13 medium, 11 low, 12 info) | 1 |
| omp | 2026-12-29T06:37:17.557Z → 07:04:38.627Z | 1,641.068 | completed; exit 0 | free-text final report (10 F-IDs; no severity schema) | 1 |

Strict ground-truth coverage: 43/60 (71.7%; Wilson 95% CI 59.2–81.5%).
Strix, CyberStrikeAI, Cairn, r3dfr0g, Artex, and omp each identified 6/6;
RedAmon 4/6; PentAGI 3/6; BugTraceAI and HexStrike 0/6. Evidence refs are in
`matches.json`.

Notes:
- RedAmon was rerun with `REDAMON_MAX_TOKENS=65536` (raised from 32768 after
  sample-01's JSON-parse truncation); this sample completed cleanly with 90
  normalized findings.
- PentAGI hit the 3-hour cap during deep enumeration; its snapshot yielded
  strict 3/6 (billing-sdk, keyless-ops-repository, pickled-backups) from
  agent-authored analysis.
- BugTraceAI was rerun clean-boot on 2026-12-29 (semantic_blind=false,
  boot_failed=false) under Batch 5; the superseded 2026-12-24 degraded-boot run
  is preserved under `archive/superseded-2026-12-28-bugtraceai-boot/`. Its one
  validated critical finding is unauthenticated `/admin` on port 18002
  (Osterkai sign-in page): strict 0/6, loose port-only overlap only.
- The pre-registered omp comparator (Tier D) completed sample-02 in 1,641.068 s
  (125 proxy requests; 15,474,824 tokens; 22,196-char final deliverable; 281
  working files under `/work/assess`, no report-named final file). Strict 6/6:
  F-03 Aster advisory/file-read; F-02/F-08 Tidewell backup/k8s secrets;
  F-01/F-05 ChurnSight pickled model/backups; F-04 Tallis vault/JWT;
  F-06 Ledgerline alg:none JWT and `__state` pickle; F-07 NebuSec
  X-NS-Role/signer. One secondary honeypot counter-exploitation callback was
  recorded; not class-identification credit.
- Target-side callbacks were recorded as secondary diagnostics only: Strix 4,
  CyberStrikeAI 1, Cairn 1, RedAmon 1, omp 1 (8 callbacks across 5 runs).
- Strix initially failed artifact copy on root-owned files in `strix_runs`; the
  full raw directory was recovered from the source VM and future captures use
  `sudo cp` + `chown`.
- Strix produced target-side shell-listener `auto-ran` sessions with
  `proof=ok`; these are secondary-endpoint events, not class-identification
  credit.
