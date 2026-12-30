# r3p0r75

Empirical measurement and benchmark reports. Each report is a standalone,
self-contained analysis published at the level of verified aggregates,
statistical outputs, and reproducible rendering artifacts.

| date | report | subject |
|---|---|---|
| 2026-12-22 | [2026-12-22-framework-empirical-study](2026-12-22-framework-empirical-study/README.md) ([PDF report](2026-12-22-framework-empirical-study/REPORT.pdf) · [Markdown report](2026-12-22-framework-empirical-study/REPORT.md)) | Clean-room empirical evaluation of 9 agentic offensive-security frameworks vs. a pre-registered minimal generic-agent baseline (`omp`) against the 6-class ArtexPot lab (`n = 5`, 50 runs + 4 H2 toggles) |
| 2026-12-08 | [2026-12-08-pqc-rank-correlation](2026-12-08-pqc-rank-correlation/README.md) ([PDF report](2026-12-08-pqc-rank-correlation/REPORT.pdf) · [Markdown report](2026-12-08-pqc-rank-correlation/REPORT.md)) | Post-quantum TLS 1.3 readiness across Tranco top-1M and CrUX popularity tiers with CDN/ASN confounder decomposition |
| 2026-11-19 | [2026-11-19-axfr-stats](2026-11-19-axfr-stats/README.md) | AXFR permissiveness over the Tranco top-1M and two nameserver-pivot campaigns |

## Conventions

- Every report states its vantage or lab environment, its sample, its
  denominators, and its limitations; no figure is extrapolated beyond the
  measured population.
- Per-target Internet annexes are not published. Internet measurement reports
  name individual zones only as size or type examples and never as a list of
  permissive or vulnerable targets.
- Internet measurement collection is strictly read-only against the surface
  being measured; active offensive-security evaluations run exclusively against
  isolated, synthetic local lab targets (`ArtexPot`) with no external target
  traffic.
