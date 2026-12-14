# Do Popular Websites Adopt Quantum-Safe Encryption First?
### An Entry-Level Statistics Walkthrough Using Real Internet Data (with Runnable R Code)

> **What this document is:** A beginner-friendly, step-by-step statistical investigation of one million websites measured on 2026-12-08. You do not need an advanced statistics background to read it. Every statistical idea is explained in plain English right when we need it, and **every single number calculated in this guide includes the exact R code snippet that produces it**.
>
> Looking for the full technical research report with every secondary breakdown (TLDs, Certificate Authorities, latency quantiles, and IPv6 DNS bounds)? See [README.md](README.md).

---

## The Big Question & The Surprise Ending

Modern web encryption protects your connection using math that today's computers cannot break—but a future large quantum computer could. To prepare, engineers built **Post-Quantum Cryptography (PQC)** for HTTPS/TLS 1.3 (specifically a hybrid key exchange called `X25519MLKEM768`).

When we designed this study, we started with a completely reasonable **hypothesis**:

> **Hypothesis ($H_1$):** More popular websites are more likely to be PQC-ready than less popular websites.

**Spoiler alert (our conclusion):** **The data refuted our hypothesis.**

1. On the famous **Tranco Top-1M** website ranking, the **least popular half** of websites (`500k–1M`: **67.98%**) is actually *more* PQC-ready than the **most popular** websites (`1–10k`: **~63.5%**).
2. A naive statistical test prints an absurdly tiny p-value ($p = 1.09 \times 10^{-186}$), tempting a beginner to declare a "massive discovery." Yet once we account for a hidden **confounding variable** (who runs the website's front door) and the fact that **386,741 websites all share one company (Cloudflare)**, the popularity effect completely disappears (**$p = 0.66$**).
3. Switching to a different definition of "popular" (**CrUX**, real human Chrome visits) flips the direction of the correlation—proving that *how you define your sample* can change the sign of a weak effect.
4. The true story is not about popularity at all: **86.53%** of websites behind a managed CDN/edge are PQC-ready, versus only **28.37%** of self-hosted/non-CDN websites—a **58.2 percentage-point chasm** driven overwhelmingly by **Cloudflare alone (65.87% of all PQC-ready sites)**.

This dataset is a textbook playground for learning statistics because it forces you to confront almost every classic beginner trap—denominators, p-values vs. effect sizes, confounding variables, clustered observations, sampling frames, and paired measurements—on real data.

---

## Which Datasets We Selected (and Why)

The measurement campaign produced five CSV files. Rather than drowning in every auxiliary table, this guide focuses on the **four datasets that tell the core statistical story**:

| # | Dataset file | Rows | What it contains | Statistical concept it teaches |
|---|---|---:|---|---|
| 1 | `tranco-top1m-r.csv.gz` | 1,000,000 | Full census of Tranco Top-1M websites (rank, HTTPS/PQC outcome, CDN/provider, ASN) | Denominators, Wilson CIs, correlation vs. effect size, confounding, clustered regression |
| 2 | `crux-top10k-delta-r.csv.gz` | 3,205 | Top-10k real Chrome-user websites absent from Tranco Top-1M (joined with Tranco's CrUX column) | Sampling frames & why your definition of "popular" matters |
| 3 | `www-calib-25k-r.csv.gz` | 25,000 | Stratified random sample (2,500 per decile) measured on *both* `example.com` and `www.example.com` | Paired binary data, McNemar's test, and measurement bias |
| 4 | `quic-calib-25k-r.csv.gz` | 25,000 | Same 25,000 domains measured over *both* TCP/443 and QUIC/HTTP3 (UDP/443) | Transport-layer sanity check & paired agreement |

*(Deliberately omitted from this introductory guide: per-TLD long tails, Certificate Authority tables, millisecond latency distributions, and the 61,568-domain IPv6-only DNS upper bound—all documented in [README.md](README.md).)*

### How to Run the R Code Snippets Yourself

Every calculation in this guide is saved as a standalone runnable script in [`r_snippets/`](r_snippets/) using **base R** (no extra CRAN packages required; if `data.table` is installed it loads the 1M-row file in ~2 seconds, otherwise it falls back to `read.csv`).

```bash
# Point to wherever you saved the exported .csv.gz files (default shown)
export PQC_DATA_DIR=/home/fr0g/pqc-work/r-datasets

# Run every calculation in this guide end-to-end (~4 minutes total)
Rscript r_snippets/run_all.R

# Or run any individual lesson standalone, e.g.:
Rscript r_snippets/01_denominators_and_headline.R
Rscript r_snippets/07_paired_mcnemar_www_and_quic.R

# Optional: generate three starter ggplot2 charts (requires ggplot2)
Rscript r_snippets/08_visualizations_ggplot2.R
```

> **Quick R Beginner Tip:** Never name your data table `df` in R! Base R already has a built-in function named `df()` (the F-distribution density). If you accidentally forget to load your data, R won't say "object not found"—it will say `object of type 'closure' is not subsettable`. That is why all our snippets name the main table `tranco`.

### Running Inside Posit Cloud (1 GB RAM Free Tier)

The full 1,000,000-row census peaks at **2.52 GB RSS** during the four 869k-row `glm()` fits in Lesson 5, which exceeds Posit Cloud's 1 GB container limit (where RStudio Server also uses ~150–250 MB). To run every lesson interactively in Posit Cloud without trimming any rank deciles:

1. **Generate the 15% proportional stratified bundle** (`5.68 MB` total compressed upload, fixed seed `20261208`) from the full export:
   ```bash
   Rscript r_snippets/make_posit_cloud_sample.R
   # Writes /home/fr0g/pqc-work/r-datasets-posit-cloud/
   #   tranco-top1m-r.csv.gz      (150,000 rows x 19 cols, 3.85 MB)
   #   crux-top10k-delta-r.csv.gz (481 rows x 19 cols, matched 15% rate)
   #   www-calib-25k-r.csv.gz, quic-calib-25k-r.csv.gz, ipv6-aaaa-bound-r.csv.gz (unchanged)
   ```
2. **Upload that folder into your Posit Cloud project** and point `PQC_DATA_DIR` at it in the R Console:
   ```r
   Sys.setenv(PQC_DATA_DIR = "/cloud/project/r-datasets-posit-cloud")
   source("r_snippets/run_all.R")
   source("r_snippets/08_visualizations_ggplot2.R")
   ```

Because every `(tranco_bin, tranco_decile)` stratum and `crux-top10k-delta-r.csv.gz` are sampled at the exact same 15% rate, the bundle is **self-weighting** (zero survey weights needed) and preserves every headline conclusion while staying well under Posit Cloud's memory cap:
- **Measured memory under a hard 1 GB cgroup cap:** `run_all.R` peaks at **453 MB RSS** (`9.9 s`), `08_visualizations_ggplot2.R` peaks at **269 MB RSS** (`2.6 s`), and base-R-only `read.csv` loads in `1.4 s` at **153 MB RSS** (all snippets automatically free intermediate subsets and `glm()` objects via `pqc_cleanup()`).
- **Headline fidelity (15% sample vs. 1M census):** HTTPS PQC `66.48%` vs. `66.46%`; CDN vs. Non-CDN gap `+58.26 pp` vs. `+58.16 pp`; Tranco Spearman $\rho = +0.0434$ vs. `+0.0409`; CrUX Spearman $\rho = -0.0346$ vs. `-0.0350` (sign flip preserved); ASN-clustered regression $p = 0.2663$ / $0.3838$ / $0.7616$ (all 95% OR CIs still straddle `1.00`). Only the smallest top bin (`1-100`, $n \approx 12$ HTTPS) has a noticeably wider Wilson CI.

---

## Lesson 1: Before Any Test, Ask "Out of What?" (Denominators & Missing Data)

### Plain-English Concept
A percentage is just a fraction: $\text{numerator} / \text{denominator}$. In real-world data, not every row can be measured—some domains have no IP address (`61,568`), some time out (`26,172`), and some run older TLS 1.2 encryption (`83,918`) where post-quantum key exchange does not even exist.

Because of this, **three completely honest people can quote three very different percentages for the exact same dataset**:

| Denominator ("out of what?") | PQC-ready sites | Total in group | Percentage | 95% Wilson CI |
|---|---:|---:|---:|---|
| All listed domains (Tranco Top-1M) | 577,814 | 1,000,000 | **57.78%** | 57.68%–57.88% |
| HTTPS-reachable websites | 577,814 | 869,385 | **66.46%** | 66.36%–66.56% |
| TLS 1.3-capable websites | 577,814 | 785,313 | **73.58%** | 73.48%–73.67% |

- Out of 1,000,000 domains, **86.94%** (`869,385`) actually answered HTTPS.
- Out of those HTTPS sites, **90.33%** (`785,313`) spoke modern TLS 1.3.
- Two rare edge cases also turned up: **613** sites (`0.071%` of HTTPS) still use an obsolete pre-standard Kyber draft, and **540** sites (`0.062%`, 95% CI `0.057%–0.068%`) broke when offered a large PQC handshake but worked on a tiny classical handshake ("ClientHello intolerance").

**Takeaway:** Whenever you read a statistic ("66% of websites are quantum-safe!"), your very first question should always be: *66% of what?* For the rest of this guide, our primary denominator is **HTTPS-reachable websites** (`869,385`), because you cannot evaluate HTTPS encryption on a domain that does not run HTTPS.

### R Code — Snippet 01 ([`r_snippets/01_denominators_and_headline.R`](r_snippets/01_denominators_and_headline.R))

```r
source("r_snippets/00_helpers.R")

tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")

n_listed <- nrow(tranco)
n_https  <- sum(tranco$https_reachable == 1)
n_tls13  <- sum(tranco$tls13_capable == 1)
n_pqc    <- sum(tranco$pqc_std == 1)
n_draft  <- sum(tranco$pqc_draft_only == 1)
n_intol  <- sum(tranco$pqc_ch_intolerant == 1)

# Compute all three headline rates with Wilson 95% confidence intervals
headline <- rbind(
  cbind(denominator = "All listed domains (Tranco 1M)", wilson_ci(n_pqc, n_listed)),
  cbind(denominator = "HTTPS-reachable domains",        wilson_ci(n_pqc, n_https)),
  cbind(denominator = "TLS 1.3-capable domains",        wilson_ci(n_pqc, n_tls13))
)
headline$pct   <- sprintf("%.2f%%", 100 * headline$rate)
headline$ci_95 <- sprintf("%.2f%%–%.2f%%", 100 * headline$low, 100 * headline$high)
print(headline[, c("denominator", "count", "denom", "pct", "ci_95")], row.names = FALSE)

# Top 8 outcome classes across all 1,000,000 domains
oc <- sort(table(tranco$eff_class), decreasing = TRUE)
print(data.frame(
  outcome    = names(oc)[1:8],
  domains    = as.integer(oc)[1:8],
  pct_listed = sprintf("%.2f%%", 100 * as.integer(oc)[1:8] / n_listed)
), row.names = FALSE)
```

---

## Lesson 2: Grouping by Popularity & Why Confidence Intervals Shrink

### Plain-English Concept
To test our hypothesis visually, we split the 1,000,000 ranked websites into **8 popularity tiers** from the giant household names (`1–100`) down to the long tail (`500k–1M`), and also into **10 equal-sized deciles** (`D1` = top 100,000; `D10` = bottom 100,000).

For every bin we compute a **Wilson 95% confidence interval (CI)**. Think of a 95% CI as an honest margin of error around a proportion:
- When a bin has only **76** reachable websites (`1–100`), a single site changing flips the percentage by more than 1 point—so the 95% CI is **21.2 percentage points wide** (`51.93%–73.12%`).
- When a bin has **445,488** websites (`500k–1M`), the 95% CI shrinks to just **0.27 percentage points wide** (`67.85%–68.12%`).
- We also run a **two-proportion $z$-test** comparing each upper bin against the bottom bin (`500k–1M`), adjusted with **Holm-Bonferroni correction** (`p.adjust(..., method = "holm")`) because testing 7 comparisons at once increases the chance of a false alarm.

### What the Data Actually Shows (Plot Twist #1)

| Popularity bin | HTTPS sites | PQC-ready | PQC rate | 95% Wilson CI | CI width | $z$ vs. bottom | $p_{\text{Holm}}$ |
|---|---:|---:|---:|---|---:|---:|---:|
| `1–100` (most popular) | 76 | 48 | **63.16%** | 51.93%–73.12% | 21.20 pp | -0.90 | 0.367 |
| `101–1k` | 694 | 439 | **63.26%** | 59.61%–66.76% | 7.16 pp | -2.67 | 0.015 |
| `1k–10k` | 7,497 | 4,766 | **63.57%** | 62.48%–64.65% | 2.18 pp | -8.12 | 1.44e-15 |
| `10k–50k` | 32,960 | 20,837 | **63.22%** | 62.70%–63.74% | 1.04 pp | -17.85 | 1.54e-70 |
| `50k–100k` | 43,627 | 28,650 | **65.67%** | 65.22%–66.11% | 0.89 pp | -9.87 | 2.22e-22 |
| `100k–250k` | 128,553 | 83,878 | **65.25%** | 64.99%–65.51% | 0.52 pp | -18.44 | 3.99e-75 |
| `250k–500k` | 210,490 | 136,333 | **64.77%** | 64.57%–64.97% | 0.41 pp | -25.84 | 2.03e-146 |
| `500k–1M` (least popular) | 445,488 | 302,863 | **67.98%** | 67.85%–68.12% | 0.27 pp | — | — |

And across the 10 equal deciles, `D1` (top 100k) is **64.51%**, stays flat around `64%–66%` through `D7`, and jumps to **71.68%** in `D10` (ranks `900k–1M`)! Every single $z$-score is **negative**, meaning the top tiers are *lower* than the bottom half—the exact opposite of what we guessed!

### R Code — Snippet 02 ([`r_snippets/02_rank_bins_and_ci_width.R`](r_snippets/02_rank_bins_and_ci_width.R))

```r
source("r_snippets/00_helpers.R")
tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")

bin_order <- c("1-100", "101-1k", "1k-10k", "10k-50k",
               "50k-100k", "100k-250k", "250k-500k", "500k-1M")

bin_tbl <- do.call(rbind, lapply(bin_order, function(b) {
  sub   <- tranco[tranco$tranco_bin == b, ]
  https <- sub[sub$https_reachable == 1, ]
  ci    <- wilson_ci(sum(https$pqc_std == 1), nrow(https))
  data.frame(
    rank_bin    = b,
    listed      = nrow(sub),
    https       = nrow(https),
    pqc         = ci$count,
    pqc_pct     = round(100 * ci$rate, 2),
    ci_low      = round(100 * ci$low, 2),
    ci_high     = round(100 * ci$high, 2),
    ci_width_pp = round(100 * (ci$high - ci$low), 2),
    edge_pct    = round(100 * mean(https$managed_edge == 1), 1)
  )
}))

# Compare bins 1..7 against the bottom bin (500k-1M) with Holm correction
bot <- bin_tbl[nrow(bin_tbl), ]
z_vals <- p_vals <- rep(NA_real_, nrow(bin_tbl))
for (i in seq_len(nrow(bin_tbl) - 1)) {
  res <- two_prop_z(bin_tbl$pqc[i], bin_tbl$https[i], bot$pqc, bot$https)
  z_vals[i] <- res$z
  p_vals[i] <- res$p
}
bin_tbl$z_vs_bottom <- round(z_vals, 2)
bin_tbl$p_holm      <- p.adjust(p_vals, method = "holm")
print(bin_tbl, row.names = FALSE)

# Equal-size deciles D1..D10
dec_tbl <- do.call(rbind, lapply(paste0("D", 1:10), function(d) {
  https <- tranco[tranco$tranco_decile == d & tranco$https_reachable == 1, ]
  ci    <- wilson_ci(sum(https$pqc_std == 1), nrow(https))
  data.frame(decile = d, https = nrow(https), pqc = ci$count,
             pqc_pct = round(100 * ci$rate, 2),
             edge_pct = round(100 * mean(https$managed_edge == 1), 1))
}))
print(dec_tbl, row.names = FALSE)
```

---

## Lesson 3: Statistical Significance Is NOT Effect Size (Spearman $\rho$ & AUROC)

### Plain-English Concept
Now let's measure the overall correlation between popularity and PQC readiness across all `869,385` HTTPS websites using three standard nonparametric tools (nonparametric means they do not assume a bell curve):

1. **Spearman's rank correlation ($\rho$):** Ranges from `-1` to `+1`. Because rank `1` is the *most* popular and rank `1,000,000` is the *least* popular, our original hypothesis ($H_1$) predicted a **negative** correlation (as rank number goes up, PQC goes down).
2. **Mann-Whitney U / AUROC (Probability of Superiority):** Imagine picking one random PQC-ready website and one random non-PQC website. **AUROC** is the probability that the PQC-ready website is *more popular* (has a lower rank number). `0.50` is a pure coin flip; `> 0.50` supports $H_1$; `< 0.50` goes against $H_1$.
3. **Cochran-Armitage trend test ($Z$):** Tests whether the PQC percentage slopes steadily up or down across the 8 ordered rank bins.

### The Numbers—and the #1 Beginner Trap

| Measure (Tranco HTTPS, $N = 869{,}385$) | Observed value | Plain-English translation |
|---|---:|---|
| Median rank of PQC-ready websites | **524,474** | Slightly *less* popular than the midpoint |
| Median rank of non-PQC websites | **489,509** | Slightly *more* popular than PQC-ready sites |
| Spearman $\rho(\log_{10} r, \text{PQC})$ | **+0.0409** ($p = 3.28 \times 10^{-319}$) | Wrong sign for $H_1$, and **tiny** (`0.04` out of `1.00`) |
| AUROC $P(\text{rank}_{\text{PQC}} < \text{rank}_{\text{non-PQC}})$ | **0.4750** (rank-biserial `-0.0501`) | Essentially a coin flip (`47.5%` vs. `50%`) |
| Cochran-Armitage trend $Z$ | **+25.86** ($p = 1.66 \times 10^{-147}$) | Upward slope toward less popular ranks |
| TLS 1.3-only subset ($N = 785{,}313$) | $\rho = \mathbf{+0.0189}$, AUROC $= \mathbf{0.4877}$ | Even closer to pure zero (`0.02`) |

**The Crucial Lesson:** Look at that p-value: **$3.28 \times 10^{-319}$** (a decimal point followed by 318 zeros!). A beginner might shout *"Massive discovery!"*—and would be completely wrong. **A p-value only measures whether a difference could be random sampling noise, NOT whether it is large or meaningful.** When $N$ is nearly one million, even a microscopic correlation of `0.04` (barely distinguishable from a 50/50 coin flip: `47.5%`) produces a p-value of $10^{-319}$. Always look at **effect size** (`rho = +0.04`, `AUROC = 0.475`) first!

### R Code — Snippet 03 ([`r_snippets/03_correlation_and_effect_size.R`](r_snippets/03_correlation_and_effect_size.R))

```r
source("r_snippets/00_helpers.R")
tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")
https  <- tranco[tranco$https_reachable == 1 & !is.na(tranco$tranco_rank), ]

# 1. Spearman's rank correlation (H1 predicts NEGATIVE rho)
sp <- suppressWarnings(cor.test(https$log10_tranco_rank, https$pqc_std, method = "spearman"))

# 2. Mann-Whitney U and AUROC = P(rank_PQC < rank_nonPQC)
r_pqc    <- as.numeric(https$tranco_rank[https$pqc_std == 1])
r_nonpqc <- as.numeric(https$tranco_rank[https$pqc_std == 0])
mw       <- wilcox.test(r_nonpqc, r_pqc, exact = FALSE, correct = FALSE)
auroc    <- as.numeric(mw$statistic) / (as.numeric(length(r_pqc)) * as.numeric(length(r_nonpqc)))

# 3. Cochran-Armitage trend test across the 8 ordered rank bins
bin_order <- c("1-100", "101-1k", "1k-10k", "10k-50k",
               "50k-100k", "100k-250k", "250k-500k", "500k-1M")
k_vec <- sapply(bin_order, function(b) sum(https$pqc_std == 1 & https$tranco_bin == b))
n_vec <- sapply(bin_order, function(b) sum(https$tranco_bin == b))
ca    <- cochran_armitage(k_vec, n_vec)

cat(sprintf("Median rank (PQC / non-PQC): %s / %s\n",
            format(round(median(r_pqc)), big.mark = ","),
            format(round(median(r_nonpqc)), big.mark = ",")))
cat(sprintf("Spearman rho = %+.4f (p = %.3e)\n", sp$estimate, sp$p.value))
cat(sprintf("AUROC        = %.4f (rank-biserial r = %+.4f)\n", auroc, 2 * auroc - 1))
cat(sprintf("Trend Z      = %+.2f (p = %.3e)\n", ca$z, ca$p))
```

---

## Lesson 4: The "Aha!" Moment — Confounding Variables & Concentration

### Plain-English Concept
Why on earth would obscure websites ranked `900,000–1,000,000` (`71.68%`) beat the Top 1,000 websites (`63.25%`)?!

In statistics, whenever a relationship looks weird or backwards, look for a **confounding variable**—a hidden third factor that is connected to *both* your X variable (rank) and your Y variable (PQC readiness).

Here, the confounder is **who terminates HTTPS for the website**: a **Managed Edge / CDN** (like Cloudflare, Fastly, Google, CloudFront, or Akamai) versus a **Non-CDN / Self-Hosted** server.

### Look at What Happens When We Split the Data by Architecture

| Architecture group | HTTPS websites | PQC-ready | PQC rate (95% CI) |
|---|---:|---:|---|
| **Managed-Edge / CDN** | 569,406 | 492,716 | **86.53%** (86.44%–86.62%) |
| **Non-CDN / Self-Hosted** | 299,979 | 85,098 | **28.37%** (28.21%–28.53%) |
| **Gap** | — | — | **+58.16 percentage points** |

Compare a **4.7 percentage-point** wiggle across popularity ranks to a **58.2 percentage-point cliff** between CDN and self-hosted websites! And look at individual providers:

| Provider | HTTPS websites | Share of HTTPS | PQC-ready | Share of **all PQC** | PQC rate | Median Tranco rank |
|---|---:|---:|---:|---:|---:|---:|
| **Cloudflare** | 386,741 | 44.48% | 380,585 | **65.87%** | **98.41%** | **552,504** |
| Non-CDN / Self-Hosted | 299,979 | 34.50% | 85,098 | 14.73% | 28.37% | 518,716 |
| AWS | 92,307 | 10.62% | 53,586 | 9.27% | 58.05% | 405,913 |
| Google | 17,493 | 2.01% | 13,728 | 2.38% | 78.48% | 450,051 |
| Azure | 15,159 | 1.74% | 6,917 | 1.20% | 45.63% | 421,230 |
| Akamai | 11,712 | 1.35% | 8,775 | 1.52% | 74.92% | 320,243 |
| Fastly | 11,231 | 1.29% | 10,614 | 1.84% | 94.51% | 305,229 |
| Alibaba | 9,054 | 1.04% | 1,438 | 0.25% | 15.88% | 368,722 |

**Read that Cloudflare row twice:**
1. **One single company (Cloudflare)** accounts for **65.87% of every PQC-ready website** in the Tranco Top-1M!
2. Notice Cloudflare's **median rank (`552,504`)**—it skews heavily toward smaller, long-tail websites (thanks to Cloudflare's free tier), while enterprise clouds like Akamai (`320,243`), AWS (`405,913`), Azure (`421,230`), and Alibaba (`368,722`) sit higher up in popularity and have lower average PQC rates.
3. Economists measure market concentration with the **Herfindahl-Hirschman Index (HHI)**—the sum of squared market shares (`0` = perfectly spread out; `1.0` = total monopoly). Across ASNs (network operators), HHI more than **doubles** from **`0.1925`** for all HTTPS sites to **`0.4077`** for PQC-ready sites (Top-10 ASNs hold **84.18%** of all PQC-ready sites!).
4. Using **Kitagawa two-factor decomposition** to split the `-4.74 pp` gap between `Top-1k` (`63.25%`) and `Bottom-500k` (`67.98%`):
   - **68.5% (`-3.25 pp`)** is purely **provider mix** (who hosts the sites in each tier).
   - **31.5% (`-1.49 pp`)** is **within-provider rate differences** (even inside Non-CDN, large shared hosts like Hostinger in the long tail turned on modern OpenSSL 3.5 defaults, lifting Non-CDN from `20.45%` in `101–1k` to `29.84%` in `500k–1M`).

### R Code — Snippet 04 ([`r_snippets/04_confounding_cdn_and_kitagawa.R`](r_snippets/04_confounding_cdn_and_kitagawa.R))

```r
source("r_snippets/00_helpers.R")
tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")
https  <- tranco[tranco$https_reachable == 1 & !is.na(tranco$tranco_rank), ]

# 1. Managed-Edge vs. Non-CDN gap
edge   <- https[https$managed_edge == 1, ]
noncdn <- https[https$managed_edge == 0, ]
print(wilson_ci(sum(edge$pqc_std == 1), nrow(edge)))
print(wilson_ci(sum(noncdn$pqc_std == 1), nrow(noncdn)))

# 2. Top 8 providers (volume, share of all PQC, PQC rate, median rank)
top_provs <- names(sort(table(https$provider), decreasing = TRUE))[1:8]
tot_https <- nrow(https)
tot_pqc   <- sum(https$pqc_std == 1)

prov_tbl <- do.call(rbind, lapply(top_provs, function(p) {
  sub <- https[https$provider == p, ]
  k   <- sum(sub$pqc_std == 1)
  data.frame(
    provider     = p,
    https        = nrow(sub),
    share_https  = round(100 * nrow(sub) / tot_https, 2),
    pqc          = k,
    share_of_pqc = round(100 * k / tot_pqc, 2),
    pqc_rate_pct = round(100 * k / nrow(sub), 2),
    median_rank  = round(median(sub$tranco_rank))
  )
}))
print(prov_tbl, row.names = FALSE)

# 3. ASN Concentration (Top-10 share and HHI)
asn_https <- sort(table(https$asn[!is.na(https$asn)]), decreasing = TRUE)
asn_pqc   <- sort(table(https$asn[!is.na(https$asn) & https$pqc_std == 1]), decreasing = TRUE)
hhi_https <- sum((as.numeric(asn_https) / tot_https)^2)
hhi_pqc   <- sum((as.numeric(asn_pqc) / tot_pqc)^2)
cat(sprintf("HHI HTTPS = %.4f | HHI PQC = %.4f\n", hhi_https, hhi_pqc))

# 4. Kitagawa two-factor decomposition (Top-1k vs. Bottom-500k)
top1k  <- https[https$tranco_rank <= 1000, ]
bot500 <- https[https$tranco_rank >= 500001, ]
kit <- kitagawa_decomp(top1k$provider, top1k$pqc_std, bot500$provider, bot500$pqc_std)
cat(sprintf("Gap = %+.2f pp | Provider mix = %+.2f pp (%.1f%%) | Within-provider = %+.2f pp (%.1f%%)\n",
            100 * kit$total_gap, 100 * kit$composition_effect, 100 * kit$composition_share,
            100 * kit$rate_effect, 100 * kit$rate_share))
```

---

## Lesson 5: Logistic Regression & How Violating Independence Breaks p-Values

### Plain-English Concept
When your outcome is binary (`0` = not PQC-ready, `1` = PQC-ready) and you want to control for multiple factors at the same time (rank + provider + TLD + Certificate Authority), you use **logistic regression** (`glm(..., family = binomial())`).

Logistic regression outputs an **Odds Ratio (OR)** for `log10(rank)`:
- Moving `+1` on `log10(rank)` means becoming **10 times less popular** (e.g., going from rank 100 to rank 1,000, or 10,000 to 100,000).
- **OR = 1.00** means popularity makes **zero difference** to your odds of being PQC-ready.
- **OR < 1.00** supports $H_1$ (less popular sites have *lower* PQC odds); **OR > 1.00** means the opposite.

**Now here is the single most valuable statistical lesson in this entire project:**
Standard `glm()` assumes every row is an **independent observation**—like 869,385 separate engineers each independently choosing whether to enable PQC. **That assumption is wildly false here!** When Cloudflare flips one config flag on `AS13335`, **369,677 rows flip from `0` to `1` simultaneously.**

To fix this, we compute **ASN-clustered standard errors** (Liang-Zeger / Huber-White sandwich SEs), grouping all domains hosted by the same network operator into one cluster (`18,250` clusters total). Watch what happens to the p-values:

| Model specification | $\beta_{\log_{10} r}$ | OR per 10x rank drop | Naive SE | **Naive $p$** | **Cluster SE** | SE inflation | **Cluster $p$** | Cluster 95% OR CI |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1. Unadjusted (HTTPS) | +0.1517 | 1.1639 | 0.0052 | `1.09e-186` | **0.1490** | **28.6x** | **0.3086** | 0.8690–1.5587 |
| 2. Adjusted +Provider/TLD/CA | +0.0292 | 1.0296 | 0.0074 | `7.57e-05` | **0.0668** | **9.0x** | **0.6618** | 0.9033–1.1737 |
| 3. Non-CDN only (+TLD/CA) | +0.0714 | 1.0740 | 0.0110 | `9.20e-11` | **0.0866** | **7.9x** | **0.4098** | 0.9063–1.2728 |
| 4. Adjusted TLS 1.3 only | -0.0163 | 0.9838 | 0.0085 | `0.0540` | **0.0609** | **7.2x** | **0.7889** | 0.8732–1.1085 |

**Pause and appreciate that table:**
- Ignoring clustering made Model 1 scream **$p = 1.09 \times 10^{-186}$**!
- Respecting ASN clustering inflated the standard error by **28.6×** and revealed **$p = 0.3086$** (and **$p = 0.6618$** after adjusting for provider, TLD, and CA; **$p = 0.7889$** among TLS 1.3 hosts). Every single 95% CI cleanly straddles `OR = 1.00` (no effect).
- Meanwhile, in the exact same clustered Model 2, **provider effects remain enormous**: being on Cloudflare multiplies your PQC odds by **71.2×** ($p = 1.56 \times 10^{-48}$), Fastly by **41.6×**, Google by **5.8×**, AWS by **2.8×**, and Azure by **2.5×** compared to self-hosted sites!

### R Code — Snippet 05 ([`r_snippets/05_logistic_regression_clustered.R`](r_snippets/05_logistic_regression_clustered.R))

```r
source("r_snippets/00_helpers.R")
tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")
https  <- tranco[tranco$https_reachable == 1 & !is.na(tranco$tranco_rank), ]

# Cluster by ASN when known, or by IP when unrouted
https$cluster_id <- ifelse(!is.na(https$asn) & https$asn > 0,
                           paste0("AS", https$asn), paste0("IP:", https$ip))

keep_top_levels <- function(x, ref, max_k, min_n) {
  x <- ifelse(is.na(x) | x == "", ref, x)
  tab <- sort(table(x), decreasing = TRUE)
  keep <- head(setdiff(names(tab[tab >= min_n]), ref), max_k)
  factor(ifelse(x %in% keep, x, ref), levels = c(ref, keep))
}

https$prov_f <- keep_top_levels(https$provider, "non-cdn", 12, 25)
https$tld_f  <- keep_top_levels(https$tld,      "com",     10, 50)
https$ca_f   <- keep_top_levels(https$ca_norm,  "other",    8, 50)

# Fit Model 1 (unadjusted) and Model 2 (adjusted), then compute ASN-clustered SEs
m1 <- glm(pqc_std ~ log10_tranco_rank, data = https, family = binomial())
m2 <- glm(pqc_std ~ log10_tranco_rank + prov_f + tld_f + ca_f,
          data = https, family = binomial())

s1 <- clustered_glm_summary(m1, https$cluster_id)
s2 <- clustered_glm_summary(m2, https$cluster_id)

print(s1[s1$term == "log10_tranco_rank", ], row.names = FALSE)
print(s2[s2$term == "log10_tranco_rank", ], row.names = FALSE)
```

---

## Lesson 6: Your Sampling Frame Can Flip the Sign (Tranco vs. CrUX)

### Plain-English Concept
In statistics, a **sampling frame** is the exact list you draw your study from. We measured **Tranco Top-1M**, which combines DNS lookups, backlinks, and web lists. That makes Tranco great for broad coverage, but its lower ranks (`500k–1M`) contain lots of parked domains, trackers, and low-traffic Cloudflare sites that few humans actually browse.

To check whether our conclusion depends on the ranking list, we cross-checked against Google's **Chrome UX Report (CrUX)**—which ranks websites strictly by **real human visits in Chrome** (`Top 1k`, `1k–5k`, `5k–10k`, `10k–50k`, `50k–100k`, `100k–500k`, `500k–1M`). Combining the `390,172` Tranco domains present in CrUX with the `3,205` CrUX Top-10k websites missing from Tranco (`crux-top10k-delta-r.csv.gz`) gives **`384,560` real-user HTTPS websites**:

| CrUX real-user tier | HTTPS sites | PQC-ready | PQC rate (95% CI) | Managed-edge share |
|---|---:|---:|---|---:|
| `Top 1k` | 967 | 685 | **70.84%** (67.89%–73.62%) | 72.5% |
| `1k–5k` | 3,854 | 2,613 | **67.80%** (66.31%–69.26%) | 72.1% |
| `5k–10k` | 4,784 | 3,312 | **69.23%** (67.91%–70.52%) | 73.6% |
| `10k–50k` | 24,805 | 17,994 | **72.54%** (71.98%–73.09%) | 75.5% |
| `50k–100k` | 30,102 | 21,656 | **71.94%** (71.43%–72.45%) | 73.8% |
| `100k–500k` | 243,554 | 171,126 | **70.26%** (70.08%–70.44%) | 68.4% |
| `500k–1M` | 76,494 | 50,843 | **66.47%** (66.13%–66.80%) | 66.1% |

**Look at what happened:**
- On CrUX, the correlation **flips sign** to **Spearman $\rho = -0.0350$**, **AUROC $= 0.5189$**, **Cochran-Armitage $Z = -16.02$**—now pointing weakly *in favor* of $H_1$!
- Yet look at the rightmost column (**Managed-edge share**): PQC readiness rises and falls in lockstep with CDN share (`75.5%` peak in `10k–50k`, dropping to `66.1%` in `500k–1M`), and the correlation magnitude stays tiny (`|rho| < 0.04`).

**Takeaway:** Whenever an effect is tiny (`|rho| ~ 0.04`), even a reasonable change in how you define your population (Tranco vs. CrUX) can flip the sign from `+0.04` to `-0.04`. Never over-interpret a tiny correlation from a single ranking list!

### R Code — Snippet 06 ([`r_snippets/06_crux_sampling_frame.R`](r_snippets/06_crux_sampling_frame.R))

```r
source("r_snippets/00_helpers.R")
tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")
delta  <- read_pqc_csv("crux-top10k-delta-r.csv.gz")

cols <- c("domain", "crux_rank", "crux_bin", "https_reachable", "pqc_std", "managed_edge")
tr_in_crux <- tranco[!is.na(tranco$crux_rank) & tranco$crux_rank > 0, cols]
delta_new  <- delta[!(delta$domain %in% tranco$domain) & !is.na(delta$crux_rank), cols]
crux_all   <- rbind(tr_in_crux, delta_new)

tier_order <- c("Top 1k", "1k-5k", "5k-10k", "10k-50k", "50k-100k", "100k-500k", "500k-1M")
tier_tbl <- do.call(rbind, lapply(tier_order, function(tier) {
  https <- crux_all[crux_all$crux_bin == tier & crux_all$https_reachable == 1, ]
  ci    <- wilson_ci(sum(https$pqc_std == 1), nrow(https))
  data.frame(crux_tier = tier, https = nrow(https), pqc = ci$count,
             pqc_pct = round(100 * ci$rate, 2),
             ci_low = round(100 * ci$low, 2), ci_high = round(100 * ci$high, 2),
             edge_pct = round(100 * mean(https$managed_edge == 1), 1))
}))
print(tier_tbl, row.names = FALSE)

ch <- crux_all[crux_all$https_reachable == 1, ]
sp <- suppressWarnings(cor.test(log10(ch$crux_rank), ch$pqc_std, method = "spearman"))
ca <- cochran_armitage(tier_tbl$pqc, tier_tbl$https)
cat(sprintf("CrUX Spearman rho = %+.4f | Cochran-Armitage Z = %+.2f\n", sp$estimate, ca$z))
```

---

## Lesson 7: Checking Your Own Measurements (Paired Data & McNemar's Test)

### Plain-English Concept
Good statisticians always ask: *"Could the way we collected the data have biased our results?"* We ran two **25,000-domain stratified calibration checks** (2,500 random domains from each of the 10 deciles):

1. **Apex vs. `www.` (`www-calib-25k-r.csv.gz`):** Did checking `example.com` miss websites that only put PQC on `www.example.com`?
2. **TCP/443 vs. QUIC/HTTP3 (`quic-calib-25k-r.csv.gz`):** Did checking TCP/443 miss websites that downgrade (or upgrade) PQC on modern HTTP/3 (UDP/443)?

Because both measurements are taken on the **exact same website**, the two columns are **paired**—you should *not* use a regular two-group chi-squared test. Instead, you build a **2×2 paired table** and run **McNemar's test** (`mcnemar.test()`), which focuses strictly on the two **disagreement cells** (`yes/no` vs. `no/yes`) to test whether disagreements tilt systematically in one direction.

### Calibration A: Apex vs. `www.` ($n = 19{,}567$ both reachable)

| | `www.` NOT PQC (`0`) | `www.` PQC-ready (`1`) |
|---|---:|---:|
| **Apex NOT PQC (`0`)** | 5,968 (agree) | **548** (`www.` only!) |
| **Apex PQC-ready (`1`)** | **143** (apex only) | 12,908 (agree) |

- Disagreement rate is **3.53%** (95% CI `3.28%–3.80%`), and it is **heavily lopsided nearly 4:1** (`548` vs. `143`, McNemar $\chi^2 = 236.20$, $p = 2.65 \times 10^{-53}$).
- **What this means:** Measuring only the bare apex domain undercounts real web PQC readiness by **1.93 percentage points** (`66.77%` apex-only vs. `68.70%` counting either host), because many companies put their main CDN-backed site on `www.` and leave a legacy redirect server on the apex.

### Calibration B: TCP/443 vs. QUIC/HTTP3 ($n = 8{,}478$ both reachable)

| | QUIC NOT PQC (`0`) | QUIC PQC-ready (`1`) |
|---|---:|---:|
| **TCP NOT PQC (`0`)** | 159 (agree) | **99** (QUIC upgrades to PQC!) |
| **TCP PQC-ready (`1`)** | **26** (QUIC downgrades!) | 8,194 (agree) |

- Exact agreement between TCP and QUIC is **98.53%** (`8,353 / 8,478`), and `97.82%` of all `8,481` QUIC-reachable endpoints negotiated PQC!
- Only **26** (`0.316%`) downgraded from PQC on TCP to non-PQC on QUIC, whereas **99** (`1.17%`) *upgraded* on QUIC (McNemar $\chi^2 = 41.47$, $p = 1.20 \times 10^{-10}$, mostly Cloudflare domains pinned to TLS 1.2 on TCP while QUIC requires TLS 1.3).
- **What this means:** Measuring TCP/443 did **not** hide a major HTTP/3 PQC gap.

### R Code — Snippet 07 ([`r_snippets/07_paired_mcnemar_www_and_quic.R`](r_snippets/07_paired_mcnemar_www_and_quic.R))

```r
source("r_snippets/00_helpers.R")

# [A] Apex vs. www. paired McNemar's test
cal      <- read_pqc_csv("www-calib-25k-r.csv.gz")
both_www <- cal[cal$both_reachable == 1, ]
tab_www  <- table(apex_pqc = both_www$apex_pqc_std, www_pqc = both_www$www_pqc_std)
print(tab_www)
print(mcnemar.test(tab_www))

apex_ci   <- wilson_ci(sum(cal$apex_pqc_std == 1), sum(cal$apex_https == 1))
either_h  <- (cal$apex_https == 1) | (cal$www_https == 1)
either_p  <- (cal$apex_pqc_std == 1) | (cal$www_pqc_std == 1)
either_ci <- wilson_ci(sum(either_p & either_h), sum(either_h))
cat(sprintf("Apex-only: %.2f%% vs. Either-host: %.2f%% (lift = %+.2f pp)\n",
            100 * apex_ci$rate, 100 * either_ci$rate, 100 * (either_ci$rate - apex_ci$rate)))

# [B] TCP/443 vs. QUIC/HTTP3 paired McNemar's test
qdf    <- read_pqc_csv("quic-calib-25k-r.csv.gz")
both_q <- qdf[qdf$both_tcp_quic == 1, ]
tab_q  <- table(tcp_pqc = both_q$tcp_pqc_std, quic_pqc = both_q$quic_pqc_std)
print(tab_q)
print(mcnemar.test(tab_q))
cat(sprintf("Exact TCP/QUIC agreement: %.2f%% | Downgrade rate: %.3f%%\n",
            100 * mean(both_q$tcp_pqc_std == both_q$quic_pqc_std),
            100 * sum(both_q$tcp_pqc_quic_downgrade == 1) / sum(both_q$tcp_pqc_std == 1)))
```

---

## Beginner's Quick-Reference Cheat Sheet

| Statistical tool | Question it answers | R function / snippet | #1 Beginner mistake to avoid |
|---|---|---|---|
| **Explicit Denominator** | "Out of *which* rows?" | `sum(x == 1) / nrow(sub)` (`01`) | Comparing percentages computed on different denominators |
| **Wilson 95% CI** | How precise is this percentage? | `wilson_ci(k, n)` (`00`, `02`) | Treating `63%` from `n = 76` as equally precise as `68%` from `n = 445k` |
| **Holm-Bonferroni** | Adjusting for multiple comparisons | `p.adjust(p, method = "holm")` (`02`) | Running 10 tests and cherry-picking one raw `p < 0.05` |
| **Spearman $\rho$ & AUROC** | How strong is the rank association? | `cor.test(..., method="spearman")`, `wilcox.test()` (`03`) | Confusing a tiny p-value (`1e-319`) with a large effect (`rho = 0.04`) |
| **Stratification & Kitagawa** | Is a hidden third variable driving this? | Group-by + `kitagawa_decomp()` (`04`) | Stopping at the overall average without checking confounders (CDNs!) |
| **Logistic Regression + Clustering** | Does X predict Y after controls and operator grouping? | `glm(..., family=binomial())` + `clustered_glm_summary()` (`05`) | Treating 369,677 Cloudflare sites as 369,677 independent observations |
| **Cross-List Validation** | Does my sampling frame distort the answer? | Compare Tranco vs. CrUX (`06`) | Assuming one convenience ranking represents "all popular websites" |
| **McNemar's Test** | Do two measurements of the *same* unit disagree asymmetrically? | `mcnemar.test(table(a, b))` (`07`) | Using an unpaired chi-squared test on paired before/after or A/B data |
