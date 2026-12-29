# Empirical Evaluation of Agentic Offensive-Security Frameworks Against ArtexPot

Clean-room empirical benchmark (`n=5` independent replicates across `10` frameworks = `50` canonical runs, plus `4` within-framework H2 toggle intervention pairs) evaluating whether active exploration-graph planning substrates improve vulnerability-class identification on the six-class ArtexPot lab and how cyber-specific harnesses compare against a pre-registered minimal generic-agent baseline (`omp`).

## Headline Results

- **Uniform LLM & environment:** All nine LLM-backed frameworks (`strix`, `bugtraceai`, `cyberstrikeai`, `pentagi`, `cairn`, `r3dfr0g`, `artex`, `redamon`, `omp`) executed 100% of inference calls (`POST /v1/chat/completions`) against `deepseek-v4.1-flash` through the same local OpenAI-compatible accounting proxy under a 3-hour (`10,800 s`) uniform wall-clock cap; `hexstrike` is a non-LLM MCP tool server (`0` LLM calls).
- **Pooled strict coverage:** `204/300` (`68.0%`; Wilson 95% CI `62.5%–73.0%`).
- **Tier A (active exploration-graph) vs non-A (`H1`, post hoc):** `107/120` (`89.2%`) vs `97/180` (`53.9%`); pooled Fisher `p=4.428e-11`, exact framework-label permutation `p=0.1905` (`40/210`), paired sample sign-flip `p=0.0625` (`5/5` samples). Framework identity explains `91.6%` of run-level coverage variance (`sample` `0.4%`, permutation `p=9.999e-05`).
- **Neither necessary nor sufficient:** Coordination-only `strix` (Tier B, `30/30`) and minimal generic-agent `omp` (Tier D, `29/30`) matched or exceeded most Tier A systems, while provisional Tier A `redamon` scored `19/30`.
- **Pre-registered generic-agent comparator (`H4`):** Nine cyber-specific frameworks pooled scored `175/270` (`64.8%`) versus `omp` `29/30` (`96.7%`; RD `-31.9 pp`, Fisher `p=0.000120`), contradicting the pre-registered expectation that minimal `omp` would underperform. Across five runs, `omp` also had the lowest billable token footprint among competitive systems (`2.09 M` uncached input + output tokens: `2.3×` lower than `r3dfr0g` and `23×` lower than `Artex`).
- **First-party authorship & right-censoring disclosures:** `r3dfr0g` (`30/30`) is authored by the study operator and pairs LLM planning with deterministic Go `FollowupRunner` probes (`--attack --credentialed`); removing `r3dfr0g` from Tier A and zeroing right-censored PentAGI runs without a final deliverable (`completed_deliverable_only_3h`, PentAGI `0/30`) are reported in `REPORT.md` §5.1.1.

## Repository Layout

| Path | Description |
|---|---|
| [`REPORT.pdf`](REPORT.pdf) | Publication-grade single-column academic PDF (17 pages, 7 embedded vector figures, 35 references, 98 verified links) compiled via Typst from `REPORT.typ` |
| [`REPORT.typ`](REPORT.typ) | Deterministic Typst manuscript generated from `analysis.json` and `h2/analysis.json` (`harness/render_typst.py`) |
| [`REPORT.md`](REPORT.md) | Full statistical and descriptive Markdown report with internal cross-links generated deterministically from `analysis.json` and `h2/analysis.json` |
| [`figures/`](figures/) | 7 vector figures (`fig1_coverage`–`fig7_callbacks_h2`) exported as `.svg` and `.pdf` (`harness/render_figures.py`), plus 1920×1080 social PNGs under `figures/linkedin/` |
| [`METHODOLOGY.md`](METHODOLOGY.md) | Clean-room protocol, pre-registration record for `omp`, metric schema, scoring rubric, and limitations |
| [`ARCHITECTURE_REVIEW.md`](ARCHITECTURE_REVIEW.md) | Static source audit and Tier A–D architecture taxonomy at pinned commits |
| [`ground-truth.json`](ground-truth.json) | Six deployed ArtexPot vulnerability classes (`18002–18006`, `18443`) |
| [`ground_truth_matches.json`](ground_truth_matches.json) | Sample-01 strict match rubric, architecture taxonomy, and comparison groups |
| [`analysis.json`](analysis.json) | Deterministic statistical output (`r3dfr0g.empirical.analysis.v3`, seed `20261222`) covering all 50 canonical runs |
| [`samples/`](samples/README.md) | Per-sample match rubrics (`matches.json`), audit notes (`NOTES.md`), and lightweight per-run manifests (`run.json`, `static_metrics.json`, `token_metrics.json`, `hashes.sha256`) |
| [`h2/`](h2/NOTES.md) | Within-framework toggle interventions (`n=1` mechanistic pairs): `h2/analysis.json`, `h2/matches.json`, `h2/NOTES.md`, and per-run manifests |
| [`harness/`](harness/) | Reproducible analysis, figure/report rendering, verification, brief, and adapter scripts |
| [`LICENSE`](LICENSE), [`CITATION.cff`](CITATION.cff) | Dual license (CC-BY-4.0 report/dataset, MIT harness scripts) and citation metadata |

### Omitted Large Raw Artifacts

To keep this public GitHub repository lightweight and within repository size limits, bulky raw run artifacts are excluded from git: per-run packet captures (`capture.pcap`, ~4.4 GiB), multi-megabyte raw framework logs and SQLite state databases, uncompressed per-port `network_metrics.json` dumps, and historical/superseded `archive/` directories. Every run's cryptographic SHA-256 manifest (`hashes.sha256`), normalized timing/token/static metadata (`run.json`, `static_metrics.json`, `token_metrics.json`), strict match rubric (`matches.json`), and complete normalized dataset (`analysis.json` and `h2/analysis.json`) are included so all figures, tables, statistics, and reports reproduce directly from this repository.

## Reproducing the Figures & Reports

From this directory, all 7 vector figures, `REPORT.md`, `REPORT.typ`, and `REPORT.pdf` regenerate byte-for-byte directly from the committed `analysis.json` and `h2/analysis.json` (the Markdown and Typst renderers use only the Python 3 standard library with no network access):

```bash
python3 harness/render_figures.py --analysis analysis.json --h2 h2/analysis.json --out-dir figures
python3 harness/render_report.py \
  --analysis analysis.json --h2 h2/analysis.json --out REPORT.md
python3 harness/render_typst.py \
  --analysis analysis.json --h2 h2/analysis.json --out REPORT.typ
typst compile REPORT.typ REPORT.pdf
```

Full end-to-end regeneration from raw captures (`harness/normalize_samples.py`, `harness/analyze_samples.py`, `harness/analyze_h2.py`, and `harness/verify_cohort.py` over every `hashes.sha256` entry) requires the complete offline raw-artifact archive.

## License

Report, documentation, and dataset artifacts are licensed under **CC-BY-4.0**; scripts under `harness/` are licensed under the **MIT License**. See `LICENSE` and `CITATION.cff`.
