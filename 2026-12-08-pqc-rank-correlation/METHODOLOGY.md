# Post-Quantum TLS 1.3 Rank-Correlation Study: Methodology

This document defines the measurement protocol, vantage controls, offline enrichment pipeline, statistical estimators, offline dataset schema, and methodological boundaries for the `2026-12-08` Post-Quantum Cryptography (PQC) TLS 1.3 readiness study.

## 1. Vantage and Read-Only Measurement Contract

All live internet probing ran on **2026-12-08 UTC (`04:36-07:54 UTC`)** from a single isolated AWS `us-east-1` Linux instance (`t3.micro`, 2 vCPU, 909 MB RAM, IPv4-only) querying the VPC recursive resolver (`10.20.0.2:53`) with `r3dfr0g` revision `3fa52369` built on Go `1.27.3` (`crypto/tls` + `golang.org/x/net/quic`).

- **Strictly read-only surface:** Every probe performs standard DNS resolution (`A`/`CNAME`, plus `AAAA`/`HTTPS`/`MX`/`NS` on calibration passes) and TLS/QUIC handshakes on port 443. No HTTP application requests, scraping, authentication attempts, fuzzing, or write operations occur.
- **No per-target publication:** In accordance with `r3p0r75` reporting policy, per-domain probe logs and target lists are kept in the offline archive (`$PQC_DATA_DIR`) and are not published in git. All published analyses operate at the level of verified aggregates, distributions, and statistical models (`analysis.json`).

## 2. Campaign Scope and Target Lists

| Campaign ID | Target list | Count | Mode | Purpose |
|---|---|---:|---|---|
| `tranco-top1m` | Tranco `648YX` (2026-12-07; Dowdall combination of CrUX, Farsight, Majestic, Radar, Umbrella) + 100% transient-timeout retry pass (`34,236 / 34,236`) merged last-observation-wins | 1,000,000 unique (`1,034,236` rows) | `--www-mode fallback` | Primary popularity census (H1, H2, H4) |
| `crux-top10k-delta` | CrUX global Top-10k origins absent from Tranco `648YX` | 3,205 | `--www-mode fallback` | Completes top real-user CrUX buckets (H3) |
| `www-calib-25k` | Seeded stratified random sample (seed `20261208`, 2,500 per Tranco decile) | 25,000 | `--www-mode both` | Quantifies apex vs. `www.` PQC discordance (H5) |
| `quic-calib-25k` | Same 25,000 stratified domains probed over UDP/443 QUIC v1 (`h3`) + DNS `AAAA`/`HTTPS` RR | 25,000 | `recon pqc-quic` | Quantifies TCP vs. QUIC/HTTP3 parity (H5) |
| `ipv6-aaaa-bound` | All 61,568 IPv4 `no_address` domains from `tranco-top1m` | 61,568 | `recon pqc-aaaa` | Hard upper bound on IPv6-only web missingness (H5) |

## 3. Deterministic Two-Stage Probe State Machine

### 3.1 TCP/443 TLS 1.3 Probe (`recon pqc`)

1. **Probe 1 (PQC-preferred TLS 1.2-1.3):** Connects on TCP/443 and offers IANA-standardized FIPS 203 ML-KEM groups in preference order (`X25519MLKEM768` `0x11EC`, `SecP256r1MLKEM768` `0x11EB`, `SecP384r1MLKEM1024` `0x11ED`, `MLKEM1024` `0x0202`) ahead of classical ECDHE (`X25519`, `P-256`, `P-384`), sending an optimistic `X25519MLKEM768` key share on flight 1. Records negotiated `CurveID`, `HelloRetryRequest` flag, cipher suite, ALPN, latency (`elapsed_ms`), and peer leaf certificate metadata. Certificate hostname and validity checks execute offline (`InsecureSkipVerify` at dial time paired with offline verification metadata) so self-signed or expired certificates do not abort KEM negotiation.
2. **Probe 2a (PQC ClientHello intolerance check):** Runs strictly when TCP/443 connects and Probe 1 fails during the TLS handshake (timeout, reset, or fatal alert). Sends a compact single-segment classical-only `ClientHello` (`X25519`, `P-256`, `P-384`). If Probe 2a completes a TLS handshake after Probe 1 failed, the host is classified `pqc_ch_intolerant` rather than unreachable.
3. **Probe 2b (Legacy Kyber draft check):** Runs strictly when Probe 1 negotiates classical TLS 1.3 (`tls13_classical`). Sends a raw RFC 8446 TLS 1.3 `ClientHello` offering `X25519Kyber768Draft00` (`0x6399`) and inspects the `ServerHello`/`HelloRetryRequest` `key_share` extension. Selection of `0x6399` reclassifies the host as `pqc_draft_only`.
4. **Effective hostname selection (`--www-mode fallback`):** Probes the bare apex first and falls back to `www.<domain>` only if the apex fails DNS, TCP, or TLS. On `www-calib-25k` (`--www-mode both`), both hostnames are probed unconditionally.

### 3.2 QUIC/HTTP3 Probe (`recon pqc-quic`) and IPv6 DNS Probe (`recon pqc-aaaa`)

- **QUIC/HTTP3:** Uses `golang.org/x/net/quic` + Go `1.27.3` `crypto/tls.QUICClient` (`h3` ALPN) over IPv4 UDP/443 with the same two-stage ML-KEM offer followed by compact classical retry upon Initial failure, alongside DNS `AAAA` and `HTTPS` RR lookups.
- **IPv6 upper bound:** Queries DNS `AAAA` (both apex and `www.`), `HTTPS` RR (and `alpn=h3`), `MX`, and `NS` records for every domain that returned `no_address` on IPv4 in `tranco-top1m`.

## 4. Offline Enrichment and Attribution

All enrichment runs offline on the captured JSONL logs:

- **CrUX real-user join:** Joins domain names against Google CrUX global Top-1M (`crux-current.csv.gz`, 1,000,000 origins) and merges the 3,205 non-overlapping `crux-top10k-delta` domains into 7 ordered CrUX buckets (`Top 1k`, `1k-5k`, `5k-10k`, `10k-50k`, `50k-100k`, `100k-500k`, `500k-1M`).
- **IP-to-ASN and AS-to-Organization mapping:** Longest-prefix match of dialed IPv4 addresses against RouteViews IPv4 BGP prefixes (`routeviews-rv2-20261206-1200.pfx2as.gz`, 1,176,011 prefixes) joined with CAIDA `20261201.as-org2info.txt.gz` (123,514 AS organizations).
- **Provider and architecture classification:** Canonical provider buckets (`cloudflare`, `aws`, `google`, `azure`, `akamai`, `fastly`, `alibaba`, `imperva`, `oracle`, `cloudfront`, `automattic`, `ddos-guard`, `tencent`, `sucuri`, etc.) are assigned from ASN ownership and `CNAME` chains; all remaining hosts map to `non-cdn`. Binary indicator `managed_edge = 1` for managed CDN/edge/cloud buckets and `0` for `non-cdn`.
- **TLD and CA normalization:** `tld` uses the coarse last domain label; `ca_norm` normalizes leaf certificate issuer organizations into standard CA families (`Let's Encrypt`, `Google Trust Services`, `Amazon Trust Services`, `DigiCert`, `Sectigo`, `GlobalSign`, `GoDaddy`, `ZeroSSL`, `SSL.com`, `Self-Signed`, `Entrust`, `Cloudflare`, `Actalis`, `Microsoft`, `other`).

## 5. Statistical Methods (`harness/stats.py` and `harness/analyze_pqc.py`)

All statistical modeling runs offline in Python 3 (`numpy` + `scipy`) with zero R or external statistical-package dependencies:

1. **Explicit denominators:** Headline readiness is reported across all listed domains ($N = 1,000,000$), HTTPS-reachable domains (primary denominator, $N = 869,385$), and TLS 1.3-capable domains ($N = 785,313$).
2. **Binomial intervals and multiplicity:** Every proportion carries a Wilson 95% score interval alongside an exact Clopper-Pearson interval via beta quantiles. Pairwise comparisons of upper strata against the bottom stratum (`500k-1M`) use pooled two-proportion $z$-tests with Holm-Bonferroni step-down adjustment.
3. **Nonparametric rank and trend statistics:** Tie-aware Spearman rank correlation $\rho(\log_{10} r, \text{PQC})$, exact tie-corrected Mann-Whitney $U$ / AUROC $= P(\text{rank}_{\text{PQC}} < \text{rank}_{\text{non-PQC}}) + 0.5 P(\text{tie})$, rank-biserial $r = 2 \cdot \text{AUROC} - 1$, and Cochran-Armitage linear trend $Z$ across ordered strata. Effect size between hosting strata additionally reports Cohen's $h$.
4. **Kitagawa two-factor decomposition:** Splits the difference between high-popularity and low-popularity PQC rates into provider-mix (composition) and within-provider (rate) effects:
   $$\Delta R = \underbrace{\sum_p (s_{\text{hi},p} - s_{\text{lo},p}) \frac{r_{\text{hi},p} + r_{\text{lo},p}}{2}}_{\text{provider-mix (composition) effect}} + \underbrace{\sum_p \frac{s_{\text{hi},p} + s_{\text{lo},p}}{2} (r_{\text{hi},p} - r_{\text{lo},p})}_{\text{within-provider (rate) effect}}$$
5. **ASN-clustered logistic regression:** Four binary logistic models are fit via damped IRLS with deviance convergence tolerance ($10^{-10}$, matching `glm.fit` under complete separation such as `automattic` at 100% PQC). Covariate levels retain up to the top 12 providers (ref `non-cdn`, min $n = 25$), top 10 TLDs (ref `.com`, min $n = 50$), and top 8 CAs (ref `other`, min $n = 50$). Cluster-robust standard errors use the Liang-Zeger / Huber-White sandwich estimator with $G / (G - 1)$ finite-cluster scaling across $G = 18,250$ clusters (`AS<asn>` when routed, `IP:<ip>` when unrouted):
   $$\widehat{V}_{\text{cluster}} = \frac{G}{G - 1} \mathbf{H}^{-1} \left(\sum_{g=1}^{G} \mathbf{u}_g \mathbf{u}_g^\top\right) \mathbf{H}^{-1}, \quad \mathbf{u}_g = \sum_{i \in g} (y_i - \hat{\mu}_i)\mathbf{x}_i$$
6. **Operator concentration:** Herfindahl-Hirschman Index $\text{HHI} = \sum_a s_a^2$ and effective number of operators $1 / \text{HHI}$ computed across all observed ASNs for HTTPS-reachable vs. PQC-ready subsets.
7. **Paired calibration tests:** Apex vs. `www.` (`n = 19,567` dual-reachable) and TCP/443 vs. QUIC/UDP 443 (`n = 8,478` dual-reachable) use continuity-corrected McNemar $\chi^2$ and exact two-sided binomial $p$-values on the discordant off-diagonal pairs.

## 6. Offline Normalized CSV Schema (`$PQC_DATA_DIR`)

`harness/normalize_pqc.py` (Python 3 standard library only) builds five gzip-compressed UTF-8 RFC 4180 CSV files directly from the raw JSONL captures and upstream enrichment inputs (`raw/` + `inputs/`), consumed by `harness/analyze_pqc.py`:

| File | Scope | Rows | Columns |
|---|---|---:|---:|
| `tranco-top1m.csv.gz` | Primary Tranco Top-1M census (retry-merged) | 1,000,000 | 52 |
| `crux-top10k-delta.csv.gz` | CrUX Top-10k origins absent from Tranco `648YX` | 3,205 | 52 |
| `www-calib-25k.csv.gz` | Stratified 25k apex vs. `www.` calibration | 25,000 | 23 |
| `quic-calib-25k.csv.gz` | Stratified 25k TCP vs. QUIC/HTTP3 + DNS calibration | 25,000 | 30 |
| `ipv6-aaaa-bound.csv.gz` | DNS `AAAA`/`HTTPS`/`MX`/`NS` census of IPv4 `no_address` | 61,568 | 12 |

Key columns in the primary 52-column exports (`tranco-top1m.csv.gz` and `crux-top10k-delta.csv.gz`):
- **Ranking:** `domain`, `tranco_rank`, `log10_tranco_rank`, `tranco_bin`, `tranco_decile`, `crux_rank`, `crux_bin`, `rank_source`.
- **Outcome:** `primary_host`, `eff_hostname`, `eff_class` (13 mutually exclusive classes), `https_reachable`, `tls13_capable`, `pqc_std`, `pqc_draft_only`, `pqc_ch_intolerant`.
- **TLS:** `tls_version`, `curve_id`, `curve_name`, `cipher_suite`, `alpn`, `hrr`, `draft_kyber_probed`, `draft_kyber_group`, `classical_fallback`.
- **Network & Attribution:** `ip`, `family`, `cnames`, `elapsed_ms`, `asn`, `as_org`, `provider`, `managed_edge`, `tld`, `ca_norm`.
- **Certificate & Audit:** `leaf_key_type`, `leaf_sig_alg`, `leaf_pqc_oid`, `cert_issuer_org`, `cert_issuer_cn`, `cert_chain_len`, `cert_self_signed`, `cert_expired`, `cert_not_yet_valid`, `cert_hostname_match`, `cert_days_to_expiry`, `apex_class`, `www_class`, `retries`, `error`, `pqc_error`, `started_at`.

## 7. Known Limitations

- Single AWS `us-east-1` IPv4 vantage (geo-routing and IP-reputation differences possible; IPv6-only web missingness bounded at `<= 0.074%`).
- Single-day snapshot (`2026-12-08 UTC`), not longitudinal velocity.
- Primary 1M sweep uses `--www-mode fallback` (`+1.93 pp` conservative apex-only bias quantified by `www-calib-25k`).
- Multi-tenant cloud ASNs (`aws`, `azure`, `google`) combine managed edge load balancers with raw customer VMs when no distinguishing `CNAME` is published, and `non-cdn` includes large shared web hosts (such as Hostinger and Hetzner).
- Every rate applies strictly to its stated Tranco `648YX` or CrUX denominator without internet-wide extrapolation.
