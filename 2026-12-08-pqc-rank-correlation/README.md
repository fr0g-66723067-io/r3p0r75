# Web popularity and post-quantum TLS readiness: Tranco top-1M and CrUX cross-check

> **New to statistics or want runnable R code?** Start with [INTRO_STATISTICS_GUIDE.md](INTRO_STATISTICS_GUIDE.md) and the standalone R scripts in [r_snippets/](r_snippets/), which walk through the core findings in plain English and reproduce every calculation directly in base R.

## 1. Purpose, hypothesis, and scope

Post-quantum key exchange for TLS 1.3 (`X25519MLKEM768`, NIST FIPS 203) moved from experimental drafts into default browser and CDN stacks during 2024–2026. A common assumption in internet security posture assessments is that popular websites adopt cryptographic upgrades first while the long tail lags behind. This study tests that hypothesis directly over a full million-domain census:

- **Primary hypothesis ($H_1$):** Higher website popularity (lower numerical rank $r$ in Tranco Top-1M, and higher real-user visit tiers in the Chrome UX Report) is positively associated with PQC TLS 1.3 key-exchange readiness.
- **Null hypothesis ($H_0$):** The probability of PQC TLS key-exchange support $P(\text{PQC}=1 \mid r)$ is independent of popularity rank $r$.
- **Mechanism question ($H_2$):** Does any observed rank gradient reflect independent operator maturity, or is it driven by CDN/managed-edge provider concentration (Cloudflare, Google, CloudFront, Fastly, Akamai)?
- **List robustness ($H_3$):** Does the direction or strength of correlation change between composite rankings (Tranco Top-1M) and real browser traffic tiers (CrUX)?
- **Protocol mechanics & bias ($H_4, H_5$):** How common are non-`X25519MLKEM768` ML-KEM groups, HelloRetryRequest (HRR) penalties, legacy `X25519Kyber768Draft00` (`0x6399`) holdouts, PQC ClientHello middlebox intolerance, PQC certificates (`ML-DSA`/`SLH-DSA`), and apex-vs-`www.` measurement discordance?

**Out of scope, by construction.** Every measurement is a read-only DNS (`A`/`CNAME`) lookup plus TLS handshake(s) on TCP/443 — no HTTP application scraping, no credentials, no write path. The study is a single-moment snapshot (2026-12-08 UTC) from one IPv4-only AWS `us-east-1` vantage. It does not measure QUIC/HTTP3 (UDP/443), IPv6 reachability, SMTP/SSH PQC, or client-side adoption, and it makes no causal claim beyond the observed stratification and regression adjustments.

## 2. Definitions and reporting conventions

Each domain is probed through a deterministic two-stage TLS protocol (`r3dfr0g recon pqc`, Go 1.27.3 `crypto/tls`):

1. **Probe 1 (PQC-preferred TLS 1.2–1.3):** Offers IANA-standardized FIPS 203 ML-KEM groups (`X25519MLKEM768` `0x11EC`, `SecP256r1MLKEM768` `0x11EB`, `SecP384r1MLKEM1024` `0x11ED`, `MLKEM1024` `0x0202`) ahead of classical ECDHE (`X25519`, `P-256`, `P-384`), recording negotiated `CurveID`, `HelloRetryRequest`, cipher suite, ALPN, and peer certificate metadata (with offline hostname/validity verification so self-signed or expired certificates do not abort KEM negotiation).
2. **Probe 2a (PQC ClientHello intolerance check):** Invoked *only* when TCP/443 connects and Probe 1 fails during the TLS handshake. Sends a compact single-segment classical-only `ClientHello` (`X25519`, `P-256`, `P-384`). If Probe 2a succeeds where Probe 1 failed, the host is classified `pqc_ch_intolerant` rather than unreachable.
3. **Probe 2b (Legacy Kyber draft check):** Invoked *only* when Probe 1 negotiates classical TLS 1.3 (`tls13_classical`). Sends a raw RFC 8446 TLS 1.3 `ClientHello` offering `X25519Kyber768Draft00` (`0x6399`) and inspects the `ServerHello`/`HelloRetryRequest` `key_share` extension; selection of `0x6399` classifies the host `pqc_draft_only`.

- **Effective endpoint (`--www-mode fallback`):** The primary sweep probes the apex domain first and falls back to `www.<domain>` only when the apex fails DNS/TCP/TLS. A separate 25,000-domain stratified calibration pass probes both hostnames (`--www-mode both`) to quantify apex-vs-`www.` bias.
- **Three explicit denominators:** All headline rates are reported against (1) **all listed domains** ($N = 1{,}000{,}000$), (2) **HTTPS-reachable domains** (completed any TLS handshake on TCP/443), and (3) **TLS 1.3-capable domains**.
- **Statistical precision & clustering:** Proportions carry Wilson 95% score intervals. Pairwise bin comparisons against the bottom bin use pooled two-proportion $z$-tests with Holm-Bonferroni correction. Because hundreds of thousands of domains share a handful of CDN operators, logistic regression models report both naive model-based SEs and **ASN/IP-clustered Huber-White (Liang-Zeger) sandwich SEs** across 18,250 clusters.

## 3. Campaign definitions and inputs

All live probing executed on 2026-12-08 UTC (04:36–07:54 UTC) from a single AWS `us-east-1` `t3.micro` Linux instance (`100.61.244.235`, 2 vCPU, 909 MB RAM, IPv4-only) querying the VPC resolver (`10.20.0.2:53`) with `r3dfr0g` revision `3fa52369` (Go 1.27.3). All verification, ASN/CDN attribution, statistical modeling, and report generation ran offline.

| campaign | target set | mode | rows | unique | HTTPS reachable | `pqc_std` |
|---|---|---|---:|---:|---:|---:|
| `tranco-top1m` | Tranco `648YX` (2026-12-07) + 100% transient-timeout retry pass (34,236/34,236) | `--www-mode fallback` | 1,034,236 | 1,000,000 | 869,385 | 577,814 |
| `crux-top10k-delta` | CrUX Top-10k origins absent from Tranco `648YX` | `--www-mode fallback` | 3,205 | 3,205 | 2,974 | 1,818 |
| `www-calib-25k` | Seeded stratified random sample (2,500 per Tranco decile) | `--www-mode both` | 25,000 | 25,000 | 21,762 | 14,951 |
| `quic-calib-25k` | Same 25,000 stratified domains probed over QUIC v1 / HTTP3 (UDP/443) + DNS `AAAA`/`HTTPS` RR | `recon pqc-quic` | 25,000 | 25,000 | 8,481 (QUIC) | 8,296 (QUIC) |
| `ipv6-aaaa-bound` | All 61,568 IPv4 `no_address` domains from `tranco-top1m` (DNS `AAAA`/`HTTPS`/`MX`/`NS`) | `recon pqc-aaaa` | 61,568 | 61,568 | 740 (`AAAA`) | — |

Offline enrichment inputs: CrUX global Top-1M (`crux-current.csv.gz`, 1,000,000 origins), RouteViews IPv4 BGP prefixes (`routeviews-rv2-20261206-1200.pfx2as.gz`, 1,176,011 prefixes), and CAIDA AS-to-organization mapping (`20261201.as-org2info.txt.gz`, 123,514 AS orgs). Full digests appear in Section 13.

## 4. Key observations

- **Primary hypothesis ($H_1$) is NOT supported on Tranco Top-1M and is statistically null after ASN clustering:** Across 869,385 HTTPS-reachable Tranco domains, standard PQC readiness (`pqc_std`) is **66.46% (66.36–66.56%)** (73.58% (73.48–73.67%) of TLS 1.3; 57.78% (57.68–57.88%) of all 1,000,000 listed domains). Contrary to $H_1$, Tranco PQC readiness is *lower* in the top ranks (`1–100`: **63.16%**, `101–1k`: **63.26%**, `1k–10k`: **63.57%**, `10k–50k`: **63.22%**) than in the bottom half (`500k–1M`: **67.98%**, peaking at **71.68%** in decile `D10`). Spearman $\rho(\log_{10} r, \text{PQC}) = +0.0409$ (AUROC $= 0.4750$). Under ASN-clustered logistic regression (18,250 clusters), the popularity slope is indistinguishable from zero both unadjusted ($\beta = +0.1517$, OR $= 1.1639$, cluster $z = +1.02$, $p = 0.3086$) and adjusted for provider, TLD, and CA ($\beta = +0.0292$, OR $= 1.0296$, cluster $z = +0.44$, $p = 0.6618$).
- **Ranking-list sign reversal on CrUX real-user tiers:** Joining against CrUX real-user visit buckets ($N = 384,560$ HTTPS-reachable origins, including the CrUX Top-10k delta) flips the sign weakly in favor of $H_1$: Spearman $\rho = -0.0350$ (AUROC $= 0.5189$, Cochran-Armitage $Z = -16.02$), peaking at **72.54%** in `10k–50k` (`Top 1k`: **70.84%**) and falling to **66.47%** in `500k–1M`. The sign flip occurs because Tranco's lower deciles contain a heavy concentration of Cloudflare-fronted long-tail and parked/DNS-derived domains (managed-edge share rises to **68.4%** in `D10`), whereas CrUX filters for real human Chrome traffic.
- **Infrastructure architecture—not popularity—dominates PQC readiness:** Managed-edge/CDN endpoints are **86.53%** PQC-ready (`492,716 / 569,406`), compared with **28.37%** (`85,098 / 299,979`) for non-CDN / self-hosted domains—a **58.2 percentage-point gap**. Among non-CDN domains alone, popularity shows no positive association ($\rho = +0.0412$; adjusted cluster-robust $\beta = +0.0714$, $p = 0.4098$).
- **Extreme provider concentration:** **Cloudflare alone** terminates **44.48%** of all HTTPS-reachable domains (`386,741`) and **65.87%** of all PQC-ready domains (`380,585`, 98.41% PQC rate, median Tranco rank 552,504). The top 10 ASNs account for **65.10%** of HTTPS domains (HHI $= 0.1925$) but **84.18%** of PQC-ready domains (HHI $= 0.4077$, more than double).
- **Algorithm monoculture & negligible HRR overhead:** `X25519MLKEM768` accounts for **577,799 / 577,814 (99.997%)** of standard PQC handshakes (`SecP384r1MLKEM1024`: 12, pure `MLKEM1024`: 2, `SecP256r1MLKEM768`: 1). Only **15** PQC handshakes (**0.003%**) required a `HelloRetryRequest`. **613** domains (0.071% of HTTPS) still accept only the obsolete `X25519Kyber768Draft00` (`0x6399`) draft. Exactly **1** domain presented a post-quantum certificate (`ML-DSA-87`, OID `2.16.840.1.101.3.4.3.19`).
- **ClientHello intolerance is real but rare and non-CDN-concentrated:** **540** domains (**0.06% (0.06–0.07%)** of HTTPS) failed the ML-KEM `ClientHello` and succeeded on the compact classical retry; **453 / 540 (83.9%)** sit on non-CDN infrastructure (`0` on Cloudflare, Fastly, Akamai, CloudFront, Imperva).
- **Apex-only measurement undercounts web PQC readiness:** In the 25,000-domain `www.` calibration pass, **3.53%** (`691 / 19,567`) of dual-reachable domains disagreed between apex and `www.`, skewed nearly **4:1** toward `www.` being PQC-ready while apex is not (`548` vs. `143`, McNemar $\chi^2 = 236.20$, $p = 2.65 \times 10^{-53}$), lifting either-host PQC readiness by **+1.93 pp** (`66.77%` apex-only vs. `68.70%` either-host).
- **QUIC/HTTP3 calibration confirms 98.53% TCP/QUIC parity and net QUIC upgrade:** Across the same 25,000 stratified domains probed over UDP/443 QUIC v1 (`h3`), **8,481** (`39.1%` of TCP-HTTPS) answered QUIC, of which **8,296 (97.82%, 95% CI 97.49–98.11%)** negotiated `X25519MLKEM768` and **32 (0.38%)** showed QUIC Initial PQC intolerance (`6x` higher than TCP). Among `8,478` dual TCP+QUIC domains, only **26 (0.316%)** downgraded from TCP PQC to classical/intolerant QUIC while **99 (1.17%)** upgraded to PQC on QUIC (97/99 Cloudflare domains serving TLS 1.2 on TCP; McNemar $\chi^2 = 41.47$, $p = 1.20 \times 10^{-10}$).
- **IPv6-only upper bound is $\le 0.074\%$ of Tranco Top-1M:** Querying DNS `AAAA` (apex and `www.`) across all `61,568` IPv4 `no_address` domains found only **740** (`1.20%` of `no_address`, **0.074%** of Tranco 1M, 95% CI `0.069–0.080%`) with any `AAAA` record and only **20** (`0.002%`) with a DNS `HTTPS` RR (`16,765` are MX-bearing mail/infrastructure zones). IPv6-only exclusion cannot shift any decile rate by more than `0.10 pp`.

## 5. Coverage and outcome decomposition

| outcome class | domains | share of listed | share of HTTPS |
|---|---:|---:|---:|
| `pqc_std` | 577,814 | 57.78% | 66.46% |
| `tls13_classical` | 206,500 | 20.65% | 23.75% |
| `tls12_or_lower` | 83,918 | 8.39% | 9.65% |
| `no_address` | 61,568 | 6.16% | — |
| `tcp_timeout` | 26,172 | 2.62% | — |
| `dns_error` | 23,197 | 2.32% | — |
| `tcp_refused` | 9,083 | 0.91% | — |
| `tls_alert` | 5,079 | 0.51% | — |
| `tls_reset` | 3,635 | 0.36% | — |
| `tcp_unreachable` | 1,328 | 0.13% | — |
| `pqc_draft_only` | 613 | 0.06% | 0.07% |
| `tls_error` | 553 | 0.06% | — |
| `pqc_ch_intolerant` | 540 | 0.05% | 0.06% |

Primary host reached: `apex` = 837,688 · `www` fallback = 31,697 · unreachable (`none`) = 130,615. All resolved attempts used IPv4 (`v4` = 915,235, `v6` = 0).

## 6. Primary hypothesis test: Tranco rank bins and deciles

### 6.1 Log-rank strata

| rank bin | listed | HTTPS | TLS 1.3 | PQC std | PQC / HTTPS (95% CI) | PQC / TLS 1.3 | intolerant | managed-edge share | vs bottom z ($p_{\text{Holm}}$) |
|---|---:|---:|---:|---:|---|---:|---:|---:|---|
| 1-100 | 100 | 76 | 67 | 48 | 63.16% (51.93–73.12%) | 71.64% | 0 (0.00%) | 76.3% | -0.90 (0.3671) |
| 101-1k | 900 | 694 | 582 | 439 | 63.26% (59.61–66.76%) | 75.43% | 1 (0.14%) | 74.6% | -2.67 (0.0153) |
| 1k-10k | 9,000 | 7,497 | 6,420 | 4,766 | 63.57% (62.48–64.65%) | 74.24% | 6 (0.08%) | 71.9% | -8.12 (1.44e-15) |
| 10k-50k | 40,000 | 32,960 | 28,487 | 20,837 | 63.22% (62.70–63.74%) | 73.15% | 46 (0.14%) | 69.7% | -17.85 (1.54e-70) |
| 50k-100k | 50,000 | 43,627 | 38,372 | 28,650 | 65.67% (65.22–66.11%) | 74.66% | 24 (0.06%) | 69.2% | -9.87 (2.22e-22) |
| 100k-250k | 150,000 | 128,553 | 114,154 | 83,878 | 65.25% (64.99–65.51%) | 73.48% | 91 (0.07%) | 67.3% | -18.44 (3.99e-75) |
| 250k-500k | 250,000 | 210,490 | 189,145 | 136,333 | 64.77% (64.57–64.97%) | 72.08% | 175 (0.08%) | 63.8% | -25.84 (2.03e-146) |
| 500k-1M | 500,000 | 445,488 | 408,086 | 302,863 | 67.98% (67.85–68.12%) | 74.22% | 197 (0.04%) | 65.0% | — |

### 6.2 Equal-count deciles (100,000 listed domains each)

| decile | HTTPS | TLS 1.3 | PQC std | PQC / HTTPS (95% CI) | PQC / TLS 1.3 | managed-edge share |
|---|---:|---:|---:|---|---:|---:|
| D1 (0k-100k) | 84,854 | 73,928 | 54,740 | 64.51% (64.19–64.83%) | 74.05% | 69.7% |
| D2 (100k-200k) | 85,200 | 75,267 | 54,985 | 64.54% (64.21–64.86%) | 73.05% | 67.5% |
| D3 (200k-300k) | 85,847 | 76,774 | 55,509 | 64.66% (64.34–64.98%) | 72.30% | 65.0% |
| D4 (300k-400k) | 83,577 | 74,570 | 53,250 | 63.71% (63.39–64.04%) | 71.41% | 62.9% |
| D5 (400k-500k) | 84,419 | 76,688 | 56,467 | 66.89% (66.57–67.21%) | 73.63% | 65.2% |
| D6 (500k-600k) | 88,466 | 80,222 | 58,361 | 65.97% (65.66–66.28%) | 72.75% | 63.9% |
| D7 (600k-700k) | 88,045 | 80,436 | 58,694 | 66.66% (66.35–66.97%) | 72.97% | 63.8% |
| D8 (700k-800k) | 90,708 | 82,801 | 61,628 | 67.94% (67.64–68.24%) | 74.43% | 65.0% |
| D9 (800k-900k) | 91,010 | 83,211 | 61,632 | 67.72% (67.42–68.02%) | 74.07% | 63.8% |
| D10 (900k-1000k) | 87,259 | 81,416 | 62,548 | 71.68% (71.38–71.98%) | 76.83% | 68.4% |

### 6.3 Nonparametric correlation and trend tests

Negative Spearman $\rho(\log_{10} r, \text{PQC})$ and AUROC $> 0.50$ indicate higher PQC readiness among more popular (lower-rank) domains; positive $\rho$ and AUROC $< 0.50$ indicate the inverse.

| cohort | denom | PQC std | rate (95% CI) | Spearman $\rho$ | AUROC | MW U $z$ | CA trend $z$ | median rank (PQC / non-PQC) |
|---|---:|---:|---|---:|---:|---:|---:|---|
| Tranco HTTPS-reachable | 869,385 | 577,814 | 66.46% (66.36–66.56%) | +0.0409 | 0.4750 | -38.27 | +25.86 | 524,474 / 489,509 |
| Tranco TLS 1.3-capable | 785,313 | 577,814 | 73.58% (73.48–73.67%) | +0.0189 | 0.4877 | -16.71 | +25.86 | 524,474 / 506,868 |
| Tranco Managed-Edge/CDN (HTTPS) | 569,406 | 492,716 | 86.53% (86.44–86.62%) | +0.0746 | 0.4370 | -38.27 | +51.79 | 520,940 / 423,431 |
| Tranco Non-CDN/Self-Hosted (HTTPS) | 299,979 | 85,098 | 28.37% (28.21–28.53%) | +0.0412 | 0.4736 | -22.54 | +21.22 | 543,320 / 509,017 |
| Tranco ∩ CrUX (Tranco rank, HTTPS) | 381,586 | 266,411 | 69.82% (69.67–69.96%) | +0.0312 | 0.4803 | -19.30 | +9.26 | 525,302 / 503,319 |
| CrUX Real-User Tiers (HTTPS) | 384,560 | 268,229 | 69.75% (69.60–69.89%) | -0.0350 | 0.5189 | +21.72 | -16.02 | 500,000 / 500,000 |

## 7. Cross-ranking validation: CrUX real-user popularity buckets

To test whether Tranco's non-web and DNS-derived tail drives the inverted slope, we joined all 1,000,000 Tranco domains against the current CrUX global Top-1M CSV (390,172 overlapping domains) and added the 3,205 CrUX Top-10k origins absent from Tranco (393,377 combined origins; 384,560 HTTPS-reachable).

| CrUX tier | listed | HTTPS | TLS 1.3 | PQC std | PQC / HTTPS (95% CI) | PQC / TLS 1.3 | managed-edge share | vs bottom z ($p_{\text{Holm}}$) |
|---|---:|---:|---:|---:|---|---:|---:|---|
| Top 1k | 1,000 | 967 | 867 | 685 | 70.84% (67.89–73.62%) | 79.01% | 72.5% | +2.86 (0.0084) |
| 1k-5k | 3,992 | 3,854 | 3,382 | 2,613 | 67.80% (66.31–69.26%) | 77.26% | 72.1% | +1.71 (0.0871) |
| 5k-10k | 4,987 | 4,784 | 4,187 | 3,312 | 69.23% (67.91–70.52%) | 79.10% | 73.6% | +3.93 (0.0003) |
| 10k-50k | 25,423 | 24,805 | 22,367 | 17,994 | 72.54% (71.98–73.09%) | 80.45% | 75.5% | +17.82 (2.59e-70) |
| 50k-100k | 30,919 | 30,102 | 27,318 | 21,656 | 71.94% (71.43–72.45%) | 79.27% | 73.8% | +17.25 (4.22e-66) |
| 100k-500k | 249,631 | 243,554 | 222,962 | 171,126 | 70.26% (70.08–70.44%) | 76.75% | 68.4% | +19.86 (5.12e-87) |
| 500k-1M | 77,425 | 76,494 | 69,353 | 50,843 | 66.47% (66.13–66.80%) | 73.31% | 66.1% | — |

On real-user Chrome traffic, PQC readiness rises from **66.47%** (`500k–1M`) to **72.54%** (`10k–50k`) and **70.84%** (`Top 1k`), mirroring managed-edge share (`66.1%` -> `75.5%` -> `72.5%`). Even here, the effect is modest (AUROC $= 0.5189$, $\rho = -0.0350$) and non-monotonic (`10k–50k` exceeds `Top 1k` and `1k–5k`).

## 8. Confounder decomposition: CDN/edge concentration vs. independent operators

### 8.1 Logistic regression with ASN-clustered standard errors

Odds ratio (OR) for `log10(rank)` is the multiplicative change in PQC odds per 10x decrease in popularity (1 rank decade); OR $< 1$ supports $H_1$. Naive SEs treat 386,741 Cloudflare domains as independent observations and understate uncertainty by roughly 10–28x; cluster SEs group residuals by ASN (or IP when unrouted).

| model specification | N | events | clusters | $\beta_{\log_{10} r}$ | OR per decade | naive SE | cluster SE | cluster $z$ | cluster $p$ | cluster 95% OR CI |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Unadjusted: PQC ~ log10(rank) [HTTPS] | 869,385 | 577,814 | 18,250 | +0.1517 | 1.1639 | 0.0052 | 0.1490 | +1.02 | 0.3086 | 0.8690–1.5587 |
| Adjusted: PQC ~ log10(rank) + Provider + TLD + CA [HTTPS] | 869,385 | 577,814 | 18,250 | +0.0292 | 1.0296 | 0.0074 | 0.0668 | +0.44 | 0.6618 | 0.9033–1.1737 |
| Non-CDN Only: PQC ~ log10(rank) + TLD + CA [HTTPS] | 299,979 | 85,098 | 18,203 | +0.0714 | 1.0740 | 0.0110 | 0.0866 | +0.82 | 0.4098 | 0.9063–1.2728 |
| Adjusted TLS 1.3 Only: PQC ~ log10(rank) + Provider + TLD + CA | 785,313 | 577,814 | 15,032 | -0.0163 | 0.9838 | 0.0085 | 0.0609 | -0.27 | 0.7889 | 0.8732–1.1085 |

In contrast, provider effects in the adjusted HTTPS model remain massive even under ASN-clustered SEs: `cloudflare` OR $= 71.19$ ($p = 1.56 \times 10^{-48}$), `imperva` OR $= 1480.4$, `fastly` OR $= 41.55$, `google` OR $= 5.81$ ($p = 1.39 \times 10^{-5}$), `aws` OR $= 2.76$ ($p = 1.08 \times 10^{-4}$), `azure` OR $= 2.51$ ($p = 1.16 \times 10^{-12}$).

### 8.2 Kitagawa two-factor decomposition

| comparison | high-pop PQC | low-pop PQC | total gap | provider-mix effect | within-provider effect | mix share | rate share |
|---|---:|---:|---:|---:|---:|---:|---:|
| Top-1k vs Bottom-500k | 63.25% (n=770) | 67.98% (n=445,488) | -4.74 pp | -3.25 pp | -1.49 pp | 68.5% | 31.5% |
| Top-10k vs Bottom-500k | 63.54% (n=8,267) | 67.98% (n=445,488) | -4.44 pp | -2.38 pp | -2.07 pp | 53.5% | 46.5% |

For `Top-1k vs Bottom-500k`, **68.5%** of the `-4.74 pp` gap is explained directly by provider mix (higher Cloudflare share in the bottom 500k vs. higher Akamai/AWS/Azure/Alibaba/self-hosted share in the top 1k).

### 8.3 Stratified rank curves: Managed-Edge/CDN vs. Non-CDN / Self-Hosted

| rank bin | Managed-Edge HTTPS | Managed-Edge PQC (95% CI) | Non-CDN HTTPS | Non-CDN PQC (95% CI) |
|---|---:|---|---:|---|
| 1-100 | 58 | 74.14% (61.62–83.65%) | 18 | 27.78% (12.50–50.87%) |
| 101-1k | 518 | 77.80% (74.02–81.17%) | 176 | 20.45% (15.16–27.01%) |
| 1k-10k | 5,391 | 79.74% (78.65–80.80%) | 2,106 | 22.17% (20.45–24.00%) |
| 10k-50k | 22,981 | 80.41% (79.90–80.92%) | 9,979 | 23.62% (22.80–24.46%) |
| 50k-100k | 30,210 | 83.74% (83.32–84.15%) | 13,417 | 24.98% (24.26–25.72%) |
| 100k-250k | 86,534 | 83.87% (83.63–84.12%) | 42,019 | 26.89% (26.47–27.32%) |
| 250k-500k | 134,348 | 85.85% (85.66–86.04%) | 76,142 | 27.57% (27.25–27.89%) |
| 500k-1M | 289,366 | 88.56% (88.45–88.68%) | 156,122 | 29.84% (29.61–30.07%) |

Remarkably, even inside the **Non-CDN / Self-Hosted** stratum, PQC readiness rises monotonically from **20.45%** (`101–1k`) to **29.84%** (`500k–1M`)—driven in part by modern shared-hosting fleets in the long tail (such as Hostinger AS47583 at **86.9%** PQC across 9,752 domains) deploying current OpenSSL 3.5 / LiteSpeed / Nginx builds by default, whereas large self-hosted enterprises in ranks 100–50k retain older enterprise TLS terminators.

### 8.4 Provider breakdown

| provider | class | HTTPS | share of HTTPS | PQC std | share of PQC | PQC / HTTPS (95% CI) | PQC / TLS 1.3 | intolerant | median rank |
|---|---|---:|---:|---:|---:|---|---:|---:|---:|
| cloudflare | edge/cdn | 386,741 | 44.48% | 380,585 | 65.87% | 98.41% (98.37–98.45%) | 99.90% | 0 | 552,504 |
| non-cdn | non-cdn | 299,979 | 34.50% | 85,098 | 14.73% | 28.37% (28.21–28.53%) | 34.38% | 453 | 518,716 |
| aws | edge/cdn | 92,307 | 10.62% | 53,586 | 9.27% | 58.05% (57.73–58.37%) | 70.02% | 7 | 405,913 |
| google | edge/cdn | 17,493 | 2.01% | 13,728 | 2.38% | 78.48% (77.86–79.08%) | 80.91% | 30 | 450,051 |
| azure | edge/cdn | 15,159 | 1.74% | 6,917 | 1.20% | 45.63% (44.84–46.42%) | 53.77% | 4 | 421,230 |
| akamai | edge/cdn | 11,712 | 1.35% | 8,775 | 1.52% | 74.92% (74.13–75.70%) | 81.16% | 0 | 320,243 |
| fastly | edge/cdn | 11,231 | 1.29% | 10,614 | 1.84% | 94.51% (94.07–94.91%) | 100.00% | 0 | 305,229 |
| alibaba | edge/cdn | 9,054 | 1.04% | 1,438 | 0.25% | 15.88% (15.14–16.65%) | 29.64% | 36 | 368,722 |
| imperva | edge/cdn | 4,330 | 0.50% | 4,317 | 0.75% | 99.70% (99.49–99.82%) | 99.86% | 0 | 342,384 |
| oracle | edge/cdn | 4,008 | 0.46% | 317 | 0.05% | 7.91% (7.11–8.79%) | 8.82% | 0 | 608,504 |
| cloudfront | edge/cdn | 3,880 | 0.45% | 3,878 | 0.67% | 99.95% (99.81–99.99%) | 99.95% | 0 | 470,082 |
| automattic | edge/cdn | 3,391 | 0.39% | 3,391 | 0.59% | 100.00% (99.89–100.00%) | 100.00% | 0 | 394,192 |
| ddos-guard | edge/cdn | 2,838 | 0.33% | 12 | 0.00% | 0.42% (0.24–0.74%) | 0.43% | 0 | 446,170 |
| tencent | edge/cdn | 2,310 | 0.27% | 220 | 0.04% | 9.52% (8.39–10.79%) | 17.17% | 10 | 399,762 |
| sucuri | edge/cdn | 2,023 | 0.23% | 2,023 | 0.35% | 100.00% (99.81–100.00%) | 100.00% | 0 | 493,915 |

### 8.5 Top-15 ASNs and concentration (HHI)

Top-10 ASN share: **65.10%** of HTTPS-reachable domains (HHI $= 0.1925$), rising to **84.18%** of all PQC-ready domains (HHI $= 0.4077$).

| ASN | organization | provider | HTTPS | share of HTTPS | PQC std | share of PQC | PQC / HTTPS (95% CI) |
|---:|---|---|---:|---:|---:|---:|---|
| AS13335 | Cloudflare, Inc. | cloudflare | 369,677 | 42.52% | 363,891 | 62.98% | 98.43% (98.39–98.47%) |
| AS16509 | Amazon.com, Inc. | aws | 82,447 | 9.48% | 54,229 | 9.39% | 65.77% (65.45–66.10%) |
| AS24940 | Hetzner Online GmbH | non-cdn | 19,913 | 2.29% | 6,223 | 1.08% | 31.25% (30.61–31.90%) |
| AS209242 | Cloudflare London, LLC | cloudflare | 17,166 | 1.97% | 16,803 | 2.91% | 97.89% (97.66–98.09%) |
| AS8075 | Microsoft Corporation | azure | 14,926 | 1.72% | 6,888 | 1.19% | 46.15% (45.35–46.95%) |
| AS16276 | OVH SAS | non-cdn | 14,278 | 1.64% | 3,715 | 0.64% | 26.02% (25.31–26.75%) |
| AS14618 | Amazon.com, Inc. | aws | 13,703 | 1.58% | 3,260 | 0.56% | 23.79% (23.08–24.51%) |
| AS396982 | Google LLC | google | 12,811 | 1.47% | 9,188 | 1.59% | 71.72% (70.93–72.49%) |
| AS54113 | Fastly, Inc. | fastly | 11,281 | 1.30% | 10,664 | 1.85% | 94.53% (94.10–94.94%) |
| AS47583 | Hostinger Operations UAB | non-cdn | 9,752 | 1.12% | 8,477 | 1.47% | 86.93% (86.24–87.58%) |
| AS14061 | DigitalOcean, LLC | non-cdn | 7,940 | 0.91% | 1,413 | 0.24% | 17.80% (16.97–18.65%) |
| AS20940 | Akamai International B.V. | akamai | 5,776 | 0.66% | 5,733 | 0.99% | 99.26% (99.00–99.45%) |
| AS37963 | Hangzhou Alibaba Advertising Co.,Ltd. | alibaba | 5,312 | 0.61% | 341 | 0.06% | 6.42% (5.79–7.11%) |
| AS19551 | Incapsula Inc | imperva | 4,330 | 0.50% | 4,317 | 0.75% | 99.70% (99.49–99.82%) |
| AS8560 | IONOS SE | non-cdn | 4,219 | 0.49% | 722 | 0.12% | 17.11% (16.01–18.28%) |

## 9. Cryptographic detail: KEM groups, HRR, draft holdouts, and PQC certificates

HelloRetryRequest (HRR) rate among `pqc_std` handshakes: **0.00% (0.00–0.00%)** (15 / 577,814).

| negotiated group | count | share of HTTPS | share of TLS 1.3 |
|---|---:|---:|---:|
| `X25519MLKEM768` | 577,799 | 66.461% | 73.576% |
| `X25519` | 237,704 | 27.342% | 30.269% |
| `P256` | 40,790 | 4.692% | 5.194% |
| `P384` | 13,077 | 1.504% | 1.665% |
| `X25519Kyber768Draft00` | 613 | 0.071% | 0.078% |
| `SecP384r1MLKEM1024` | 12 | 0.001% | 0.002% |
| `MLKEM1024` | 2 | 0.000% | 0.000% |
| `SecP256r1MLKEM768` | 1 | 0.000% | 0.000% |

- **Algorithm monoculture:** `X25519MLKEM768` accounts for **99.997%** of all standardized PQC handshakes; the 15 non-`X25519MLKEM768` ML-KEM servers (`12` `SecP384r1MLKEM1024`, `2` pure `MLKEM1024`, `1` `SecP256r1MLKEM768`) are also the exact 15 handshakes that triggered HRR.
- **Legacy draft holdouts:** 613 TLS 1.3 domains (0.071% of HTTPS) rejected all FIPS 203 ML-KEM groups yet selected the obsolete `X25519Kyber768Draft00` (`0x6399`).
- **Post-quantum certificates baseline:** Across 869,385 leaf certificates, exactly **1** presented a NIST PQC OID (`ML-DSA-87`, OID `2.16.840.1.101.3.4.3.19`, on a non-CDN host also negotiating `X25519MLKEM768`), confirming that WebPKI authentication remains effectively 100.00% classical (`RSA`/`ECDSA`) as of December 2026.

## 10. Sensitivity and calibration passes (`www.`, QUIC/HTTP3, and IPv6-only bound)

### 10.1 Apex vs. `www.` calibration subsample ($N = 25{,}000$)

- **Reachability:** both reachable = 19,567 · apex-only = 1,419 · `www.`-only = 776 · neither = 3,238.
- **Paired PQC agreement (both reachable, $n = 19,567$):** both PQC = 12,908 · neither PQC = 5,968 · apex PQC / `www.` not = 143 · `www.` PQC / apex not = 548 (overall discordance **3.53% (3.28–3.80%)**, McNemar $\chi^2 = 236.20$, $p = 2.65 \times 10^{-53}$).
- **Bias magnitude:** An apex-only survey measures **66.77% (66.13–67.40%)** vs. **68.70% (68.08–69.32%)** when counting either host (`+1.93 pp`), because many brands host their primary CDN-fronted web application on `www.` while keeping a legacy redirector on the apex.

### 10.2 QUIC / HTTP3 (UDP/443) PQC calibration ($N = 25{,}000$)

Probing the same 25,000 stratified domains (2,500 per decile) over IPv4 UDP/443 with `golang.org/x/net/quic` + Go 1.27 `crypto/tls.QUICClient` (`h3` ALPN, two-stage ML-KEM + compact classical retry) plus DNS `AAAA` and `HTTPS` RR lookups:

- **QUIC reachability & PQC:** **8,481 / 25,000** answered QUIC v1 (`39.1%` of TCP-HTTPS): **8,296** `quic_pqc_std` (**97.82%**, 95% CI `97.49–98.11%`, 100.0% `X25519MLKEM768`), **153** `quic_classical` (`1.80%`), and **32** `quic_pqc_intolerant` (**0.38%**, 95% CI `0.27–0.53%` — `6x` the TCP ClientHello intolerance rate, consistent with multi-packet QUIC `Initial` MTU sensitivity).
- **Paired TCP/443 vs. QUIC/UDP 443 concordance ($n = 8,478$ dual-reachable):** both PQC = **8,194** (`96.65%`), neither PQC = **159** (`1.88%`), TCP PQC → QUIC non-PQC downgrade = **26** (**0.316%** of TCP-PQC + QUIC hosts: 15 non-CDN, 9 Cloudflare, 1 Google, 1 other), QUIC PQC → TCP non-PQC upgrade = **99** (`1.17%`, 97/99 Cloudflare domains serving TLS 1.2 on TCP while QUIC v1 mandates TLS 1.3; McNemar $\chi^2 = 41.47$, $p = 1.20 \times 10^{-10}$).
- **Decile profile:** Like TCP PQC, QUIC/H3 availability (`31.6%` of HTTPS in `D1` → `49.5%` in `D10`) and dual-stack `AAAA` (`32.8%` in `D1` → `45.6%` in `D10`) both rise in the lower Tranco deciles because Cloudflare accounts for **84.0%** (`7,120 / 8,478`) of QUIC-reachable endpoints.

| decile | TCP HTTPS | QUIC reachable (% of HTTPS) | QUIC PQC (% of QUIC) | TCP→QUIC downgrades | dual-stack `AAAA` (% of 2,500) | DNS `HTTPS` `h3` RR |
|---|---:|---:|---:|---:|---:|---:|
| D1 | 2,097 | 663 (31.6%) | 648 (97.74%) | 2 | 819 (32.8%) | 426 |
| D2 | 2,109 | 710 (33.7%) | 694 (97.75%) | 3 | 869 (34.8%) | 519 |
| D3 | 2,161 | 743 (34.4%) | 719 (96.77%) | 4 | 919 (36.8%) | 544 |
| D4 | 2,104 | 714 (33.9%) | 701 (98.18%) | 2 | 836 (33.4%) | 514 |
| D5 | 2,133 | 807 (37.8%) | 785 (97.27%) | 3 | 938 (37.5%) | 629 |
| D6 | 2,204 | 899 (40.8%) | 880 (97.89%) | 1 | 1,002 (40.1%) | 695 |
| D7 | 2,212 | 917 (41.5%) | 903 (98.47%) | 4 | 981 (39.2%) | 747 |
| D8 | 2,277 | 977 (42.9%) | 955 (97.75%) | 5 | 1,062 (42.5%) | 693 |
| D9 | 2,288 | 963 (42.1%) | 946 (98.23%) | 2 | 1,005 (40.2%) | 715 |
| D10 | 2,198 | 1,088 (49.5%) | 1,065 (97.89%) | 0 | 1,140 (45.6%) | 911 |

### 10.3 IPv6-only upper bound ($N = 61{,}568$ IPv4 `no_address` domains)

Querying DNS `AAAA` (both apex and `www.`), `HTTPS`, `MX`, and `NS` records over IPv4 DNS for every domain that returned `no_address` on IPv4 establishes a hard ceiling on IPv6-only web missingness:

- **Domains with any `AAAA` record:** **740 / 61,568** (`1.20%`, 95% CI `1.12–1.29%`) — `134` on apex and `661` on `www.` — giving a hard upper bound of **0.074% (0.069–0.080%)** of the Tranco Top-1M (`47–103` domains per 100k decile, `<0.10%` in every decile).
- **Web vs. non-web composition of IPv4 `no_address`:** Only **20** domains (`0.002%` of 1M, `8` advertising `h3`) publish a DNS `HTTPS` RR, whereas **16,765** (`27.2%`) publish `MX` records and **59,016** (`95.9%`) hold active `NS` delegations without web address records.

## 11. Breakdown by TLD and Certificate Authority

### 11.1 Top 20 TLDs (by HTTPS-reachable count; coarse last-label proxy)

| TLD | HTTPS | TLS 1.3 | PQC std | PQC / HTTPS (95% CI) | PQC / TLS 1.3 | intolerant |
|---|---:|---:|---:|---|---:|---:|
| `.com` | 376,762 | 344,018 | 272,822 | 72.41% (72.27–72.55%) | 79.30% | 228 |
| `.org` | 38,451 | 35,180 | 26,221 | 68.19% (67.73–68.66%) | 74.53% | 18 |
| `.net` | 33,634 | 29,420 | 19,380 | 57.62% (57.09–58.15%) | 65.87% | 28 |
| `.uk` | 31,862 | 30,710 | 27,784 | 87.20% (86.83–87.56%) | 90.47% | 1 |
| `.de` | 27,121 | 25,442 | 12,181 | 44.91% (44.32–45.51%) | 47.88% | 31 |
| `.ru` | 25,608 | 19,623 | 6,481 | 25.31% (24.78–25.84%) | 33.03% | 22 |
| `.nl` | 15,078 | 14,510 | 11,366 | 75.38% (74.69–76.06%) | 78.33% | 2 |
| `.jp` | 14,135 | 10,826 | 5,560 | 39.33% (38.53–40.14%) | 51.36% | 4 |
| `.br` | 13,446 | 11,951 | 8,397 | 62.45% (61.63–63.26%) | 70.26% | 0 |
| `.in` | 10,044 | 8,837 | 5,903 | 58.77% (57.81–59.73%) | 66.80% | 14 |
| `.fr` | 9,282 | 8,209 | 5,170 | 55.70% (54.69–56.71%) | 62.98% | 1 |
| `.it` | 9,145 | 8,053 | 5,366 | 58.68% (57.66–59.68%) | 66.63% | 3 |
| `.io` | 8,623 | 8,148 | 6,915 | 80.19% (79.34–81.02%) | 84.87% | 0 |
| `.pl` | 8,453 | 7,741 | 4,879 | 57.72% (56.66–58.77%) | 63.03% | 4 |
| `.ca` | 6,896 | 6,391 | 5,319 | 77.13% (76.13–78.11%) | 83.23% | 2 |
| `.co` | 6,607 | 6,079 | 4,998 | 75.65% (74.60–76.67%) | 82.22% | 1 |
| `.us` | 6,597 | 6,403 | 5,983 | 90.69% (89.97–91.37%) | 93.44% | 0 |
| `.au` | 6,476 | 5,899 | 4,766 | 73.59% (72.51–74.65%) | 80.79% | 1 |
| `.cn` | 6,414 | 4,130 | 1,090 | 16.99% (16.09–17.93%) | 26.39% | 56 |
| `.cc` | 5,413 | 5,182 | 4,565 | 84.33% (83.34–85.28%) | 88.09% | 4 |

Regional and infrastructure divergence is stark: `.uk` (**87.20%**), `.nl` (**75.38%**), and `.com` (**72.41%**) lead, while `.ru` (**25.31%**) and `.jp` (**39.33%**) trail sharply—reflecting local hosting/CDN ecosystems and sovereign TLS deployments.

### 11.2 Top 15 Certificate Authorities

| Certificate Authority | HTTPS | TLS 1.3 | PQC std | PQC / HTTPS (95% CI) | PQC / TLS 1.3 | intolerant |
|---|---:|---:|---:|---|---:|---:|
| Let's Encrypt | 407,414 | 375,170 | 243,371 | 59.74% (59.58–59.89%) | 64.87% | 231 |
| Google Trust Services | 256,995 | 252,470 | 251,839 | 97.99% (97.94–98.05%) | 99.75% | 0 |
| Amazon Trust Services | 51,337 | 41,265 | 32,443 | 63.20% (62.78–63.61%) | 78.62% | 1 |
| DigiCert | 44,740 | 33,797 | 16,852 | 37.67% (37.22–38.12%) | 49.86% | 74 |
| Sectigo | 30,274 | 22,834 | 7,464 | 24.65% (24.17–25.14%) | 32.69% | 30 |
| other | 27,370 | 20,132 | 6,122 | 22.37% (21.88–22.87%) | 30.41% | 104 |
| GlobalSign | 21,856 | 16,128 | 6,934 | 31.73% (31.11–32.35%) | 42.99% | 37 |
| GoDaddy | 14,820 | 11,635 | 7,881 | 53.18% (52.37–53.98%) | 67.74% | 8 |
| ZeroSSL | 4,743 | 3,882 | 1,513 | 31.90% (30.59–33.24%) | 38.97% | 39 |
| SSL.com | 3,816 | 3,203 | 617 | 16.17% (15.03–17.37%) | 19.26% | 4 |
| Self-Signed | 2,318 | 1,557 | 382 | 16.48% (15.03–18.05%) | 24.53% | 9 |
| Entrust | 1,155 | 827 | 440 | 38.10% (35.34–40.93%) | 53.20% | 0 |
| Cloudflare | 1,067 | 1,031 | 992 | 92.97% (91.28–94.36%) | 96.22% | 0 |
| Actalis | 963 | 870 | 641 | 66.56% (63.52–69.47%) | 73.68% | 0 |
| Microsoft | 517 | 512 | 323 | 62.48% (58.22–66.54%) | 63.09% | 3 |

Google Trust Services' **97.99%** PQC rate (across 256,995 domains) reflects Cloudflare's Universal SSL default issuer pipeline alongside Google properties; traditional enterprise CAs (`DigiCert` 37.67%, `GlobalSign` 31.73%, `Sectigo` 24.65%, `SSL.com` 16.17%) strongly co-occur with non-CDN enterprise appliances.

## 12. Handshake latency quantiles (ms)

| outcome class | count | p50 ms | p90 ms | p99 ms |
|---|---:|---:|---:|---:|
| `pqc_std` | 577,814 | 8 | 184 | 468 |
| `tls13_classical` | 206,500 | 396 | 892 | 2,034 |
| `tls12_or_lower` | 83,918 | 304 | 711 | 1,826 |
| `no_address` | 61,568 | 18 | 228 | 481 |
| `tcp_timeout` | 26,172 | 6,000 | 6,001 | 12,001 |
| `dns_error` | 23,197 | 31 | 5,000 | 5,001 |
| `tcp_refused` | 9,083 | 98 | 239 | 1,262 |
| `tls_alert` | 5,079 | 436 | 1,038 | 3,658 |
| `tls_reset` | 3,635 | 92 | 2,788 | 10,398 |
| `tcp_unreachable` | 1,328 | 787 | 3,216 | 4,732 |
| `pqc_draft_only` | 613 | 391 | 600 | 1,287 |
| `tls_error` | 553 | 392 | 984 | 4,599 |
| `pqc_ch_intolerant` | 540 | 5,476 | 8,984 | 10,950 |

The 50x median latency gap between `pqc_std` (**8 ms**) and `tls13_classical` (**396 ms**) is an infrastructure artifact, not a cryptographic speedup: `pqc_std` handshakes predominantly terminate at US-East-1 anycast CDN POPs milliseconds away from the AWS vantage, whereas `tls13_classical` hosts disproportionately live on geographically distant single-origin servers (and additionally pay Probe 2b's raw `0x6399` round-trip).

## 13. Data provenance and reproducibility

Every table in this report is deterministically generated from the verified corpora below (raw JSONL and R-ready `.csv.gz` exports archived outside this repository at `/home/fr0g/pqc-work/` with `SHA256SUMS` and `DATA_DICTIONARY.md`). Independent cross-validation of Spearman $\rho$, unadjusted GLM $\beta$/OR, managed-edge vs. non-CDN rates, and McNemar's test was confirmed to 4 decimal places in R (`Rscript analyze_in_r.R`).

| role | file | rows | unique | bad | sha256 (prefix) |
|---|---|---:|---:|---:|---|
| `tranco-input` | `tranco-648YX.csv` | 1,000,000 | 1,000,000 | 0 | `a699cbdb912c…` |
| `crux-input` | `crux-current.csv.gz` | 1,000,000 | 1,000,000 | 0 | `410165bb4a6b…` |
| `pfx2as-input` | `routeviews-rv2-20261206-1200.pfx2as.gz` | 1,176,011 | 1,176,011 | 0 | `004bfd347011…` |
| `as-org-input` | `20261201.as-org2info.txt.gz` | 123,514 | 123,514 | 0 | `d3375f2af14c…` |
| `tranco-top1m` | `tranco-top1m.jsonl` | 1,034,236 | 1,000,000 | 0 | `b5273e70bf67…` |
| `crux-top10k-delta` | `crux-top10k-delta.jsonl` | 3,205 | 3,205 | 0 | `08bee454e8c7…` |
| `www-calib-25k` | `www-calib-25k.jsonl` | 25,000 | 25,000 | 0 | `060734dfffa4…` |
| `quic-calib-25k` | `quic-calib-25k.jsonl.gz` | 25,000 | 25,000 | 0 | `90005a22ce6c…` |
| `ipv6-aaaa-bound` | `ipv6-aaaa-bound.jsonl.gz` | 61,568 | 61,568 | 0 | `4610980c577a…` |
| `r-export-primary` | `tranco-top1m-r.csv.gz` | 1,000,000 | 1,000,000 | 0 | `ac18e954b512…` |
| `r-export-delta` | `crux-top10k-delta-r.csv.gz` | 3,205 | 3,205 | 0 | `9435d4e395d4…` |
| `r-export-calib` | `www-calib-25k-r.csv.gz` | 25,000 | 25,000 | 0 | `b808d577df98…` |
| `r-export-quic` | `quic-calib-25k-r.csv.gz` | 25,000 | 25,000 | 0 | `fae21c425b59…` |
| `r-export-aaaa` | `ipv6-aaaa-bound-r.csv.gz` | 61,568 | 61,568 | 0 | `c7d75c455f38…` |

## 14. Limitations

- **Single IPv4 AWS vantage:** Geo-routed CDNs or IP-reputation firewalls may behave differently from AWS `us-east-1` than from residential networks, and dual-stack IPv6 TLS handshakes were not executed (`v6 = 0`); however, Section 10.3 bounds IPv6-only domains at $\le 0.074\%$ (`740 / 1,000,000`).
- **Primary 1M census is TCP/443:** SMTP STARTTLS and SSH are excluded, and QUIC/HTTP3 (UDP/443) was measured on the 25,000-domain stratified calibration subsample rather than all 1M domains (Section 10.2 establishes `98.53%` TCP/QUIC parity and a `0.316%` TCP→QUIC downgrade rate).
- **Snapshot, not longitudinal trend:** Rates reflect 2026-12-08 UTC and cannot estimate deployment velocity.
- **Fallback vs. dual-host bias:** The primary 1M pass used `--www-mode fallback`; the 25k calibration pass quantifies the resulting conservative apex-only bias (`+1.93 pp` either-host lift when both respond).
- **Coarse provider attribution:** Multi-tenant cloud ASNs (`aws`, `azure`, `google`) combine managed load balancers/CDNs with raw customer VMs where no distinguishing `CNAME` is exposed, and `non-cdn` includes large shared web hosts (such as Hostinger and Hetzner) that manage TLS centrally for tens of thousands of customers.
- **No internet-wide extrapolation:** Every rate applies strictly to its stated Tranco `648YX` or CrUX denominator.

## 15. Security and deployment implications

1. **Popularity is not a proxy for harvest-now-decrypt-later (HNDL) resilience.** Relying on rank-based heuristics overestimates PQC deployment among high-profile enterprise, financial, and regional websites that self-host TLS on legacy appliances (`~28%` non-CDN readiness vs. `~87%` managed edge) and underestimates PQC coverage in the Cloudflare-fronted long tail.
2. **PQC deployment is structurally centralized—both an accelerator and a monoculture.** Six providers (Cloudflare, AWS, Google, Fastly, Akamai, Azure) deliver over 80% of all observed PQC endpoints, and `X25519MLKEM768` accounts for 99.997% of PQC handshakes. Default-on edge rollouts brought two-thirds of the reachable web to post-quantum key exchange in under two years, but also mean that edge-origin links (CDN-to-origin backhauls) and independent origin servers remain the largest unmeasured HNDL blind spot.
3. **Middlebox intolerance (`0.062%`, 540 domains) is concentrated almost exclusively outside managed CDNs.** Organizations operating on-premise WAFs, load balancers, or DPI appliances that drop multi-segment `ClientHello` packets (>1,460 bytes) risk silent connection failures or forced classical downgrades as browsers default to hybrid ML-KEM.
4. **Key exchange is largely deployed; post-quantum authentication has barely begun.** With 577,814 domains negotiating ML-KEM key exchange and only 1 presenting an `ML-DSA-87` certificate, the next multi-year phase of the PQC transition shifts from TLS key-exchange defaults to WebPKI certificate sizes, CT logs, and signature-algorithm agility.
