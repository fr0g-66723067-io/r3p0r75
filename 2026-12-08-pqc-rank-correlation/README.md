# Web Popularity and Post-Quantum TLS 1.3 Readiness: Tranco Top-1M and CrUX Cross-Validation

Read-only internet measurement study (`1,000,000` Tranco Top-1M domains + `393,377` combined CrUX real-user origins + `3` targeted calibration passes) evaluating whether popular websites adopt standardized post-quantum TLS 1.3 key exchange (`X25519MLKEM768`, NIST FIPS 203) faster than the long tail, or whether managed-edge and CDN provider concentration dominates deployment.

## Headline Results

- **Primary denominator (`HTTPS-reachable`):** Across `869,385` HTTPS-reachable Tranco `648YX` domains measured on `2026-12-08 UTC` from AWS `us-east-1`, standardized FIPS 203 ML-KEM readiness (`pqc_std`) is **66.46% (Wilson 95% CI 66.36%-66.56%)**, compared with **73.58%** of TLS 1.3-capable domains (`785,313`) and **57.78%** of all `1,000,000` listed domains.
- **Popularity hypothesis (`H1`) refuted and null under ASN clustering:** Top Tranco strata (`1-100`: `63.16%`; `101-1k`: `63.26%`; `1k-10k`: `63.57%`) trail the bottom half (`500k-1M`: `67.98%`, peaking at `71.68%` in decile `D10`; Spearman `rho = +0.0409`, AUROC `= 0.4750`). Grouping observations by operator ASN (`18,250` clusters) inflates logistic regression standard errors by `7x-29x` and puts every popularity 95% odds-ratio interval cleanly across `1.00` (unadjusted `p = 0.3086`; adjusted for provider, TLD, and CA `p = 0.6618`; non-CDN only `p = 0.4098`; TLS 1.3 only `p = 0.7889`).
- **Sampling-frame sign reversal (`H3`):** Cross-validating against Google CrUX real-user Chrome traffic buckets (`384,560` HTTPS-reachable origins) flips the weak rank correlation sign (`rho = -0.0350`, AUROC `= 0.5189`, peaking at `72.54%` in `10k-50k` and falling to `66.47%` in `500k-1M`), tracking managed-edge share in both lists.
- **Infrastructure dominates popularity (`H2`):** Managed-edge/CDN endpoints are **86.53%** PQC-ready versus **28.37%** for non-CDN self-hosted domains (a **+58.16 percentage-point chasm**, Cohen's `h = 1.267`). **Cloudflare alone** delivers **65.87%** of all PQC-ready websites (`380,585` domains, `98.41%` rate), more than doubling ASN Herfindahl-Hirschman concentration from `0.1925` (all HTTPS) to `0.4077` (PQC-ready). Kitagawa decomposition attributes **68.5%** of the `Top-1k` vs. `Bottom-500k` inversion directly to provider mix.
- **Protocol mechanics & calibrations (`H4`, `H5`):** `X25519MLKEM768` accounts for **99.997%** of PQC handshakes (`15` HRRs; `613` legacy `0x6399` Kyber draft holdouts; `540` ClientHello-intolerant hosts, `83.9%` non-CDN; `1` `ML-DSA-87` post-quantum leaf certificate). Apex-only probing undercounts either-host PQC by `1.93 pp` (4:1 tilt toward `www.`, McNemar `p = 2.65e-53`); QUIC/HTTP3 confirms `98.53%` TCP parity (`97.82%` QUIC PQC rate); and DNS `AAAA` bounds IPv6-only missingness at `<= 0.074%` (`740 / 1,000,000`).

## Repository Layout

| Path | Description |
|---|---|
| [`REPORT.pdf`](REPORT.pdf) | Publication-grade single-column academic PDF (7 embedded vector figures, 19 tables, 20 references, verified cross-links) compiled via Typst from `REPORT.typ` |
| [`REPORT.typ`](REPORT.typ) | Deterministic Typst manuscript generated from `analysis.json` (`harness/render_typst.py`) |
| [`REPORT.md`](REPORT.md) | Full statistical and descriptive Markdown report with inline SVG figures and internal cross-links (`harness/render_report.py`) |
| [`figures/`](figures/) | 7 vector figures (`fig1_denominators_ranks` through `fig7_tlds_cas`) exported as `.svg` and `.pdf` (`harness/render_figures.py`), plus 1920x1080 social PNGs under `figures/linkedin/` |
| [`METHODOLOGY.md`](METHODOLOGY.md) | Two-stage TLS/QUIC/DNS probing protocol, offline BGP/CAIDA enrichment, statistical estimators, offline CSV data dictionary, and limitations |
| [`analysis.json`](analysis.json) | Deterministic canonical statistical output (`r3dfr0g.pqc.analysis.v1`) recomputed in Python from all 5 measurement campaigns |
| [`harness/`](harness/) | Reproducible Python normalization (`normalize_pqc.py`), analysis (`stats.py`, `analyze_pqc.py`), rendering (`render_figures.py`, `render_report.py`, `render_typst.py`), and integrity verification (`verify_study.py`) scripts |
| [`LICENSE`](LICENSE), [`CITATION.cff`](CITATION.cff) | Dual license (CC-BY-4.0 report/dataset, MIT harness scripts) and citation metadata |

### Omitted Large Raw Artifacts

To keep this public repository lightweight and avoid publishing per-domain target annexes, the raw JSONL captures (~600 MB) and normalized gzipped CSV corpora (~48 MB) remain in the offline measurement archive (`$PQC_DATA_DIR`). Every dataset's cryptographic SHA-256 digest and row count are recorded in `analysis.json` and Appendix A, and all 7 vector figures, `REPORT.md`, `REPORT.typ`, and `REPORT.pdf` regenerate deterministically directly from the committed `analysis.json`.

## Reproducing the Figures and Reports

From this directory, all 7 vector figures, `REPORT.md`, `REPORT.typ`, and `REPORT.pdf` regenerate deterministically from `analysis.json` (`render_report.py`, `render_typst.py`, and `verify_study.py` use only the Python 3 standard library with zero network access):

```bash
python3 harness/render_figures.py --analysis analysis.json --out-dir figures --linkedin
python3 harness/render_report.py --analysis analysis.json --out REPORT.md
python3 harness/render_typst.py --analysis analysis.json --out REPORT.typ
typst compile REPORT.typ REPORT.pdf
python3 harness/verify_study.py --analysis analysis.json
```

Full end-to-end recomputation from raw JSONL captures + enrichment inputs (`normalize_pqc.py` uses Python 3 stdlib only; `analyze_pqc.py` requires `numpy` and `scipy`):

```bash
python3 harness/normalize_pqc.py \
  --raw-dir "$PQC_ARCHIVE/raw" \
  --inputs-dir "$PQC_ARCHIVE/inputs" \
  --out-dir "$PQC_DATA_DIR"
python3 harness/analyze_pqc.py \
  --data-dir "$PQC_DATA_DIR" \
  --inputs-dir "$PQC_ARCHIVE/inputs" \
  --raw-dir "$PQC_ARCHIVE/raw" \
  --out analysis.json
```

## License

Report, documentation, and aggregate dataset artifacts are licensed under **CC-BY-4.0**; Python scripts under `harness/` are licensed under the **MIT License**. See [LICENSE](LICENSE) and [CITATION.cff](CITATION.cff).
