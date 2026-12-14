#!/usr/bin/env Rscript
# 04_confounding_cdn_and_kitagawa.R — Lesson 4: Confounding Variables & Decomposition.
# Shows why infrastructure choice (Managed-Edge/CDN vs. Non-CDN) explains the pattern:
# provider rates, Cloudflare concentration (HHI), stratified curves, and Kitagawa decomposition.

if (!exists("read_pqc_csv")) {
  args <- commandArgs(trailingOnly = FALSE)
  f <- sub("^--file=", "", grep("^--file=", args, value = TRUE))
  source(file.path(if (length(f)) dirname(normalizePath(f[1])) else ".", "00_helpers.R"))
}

cat("=== SNIPPET 04: CONFOUNDING (CDN vs NON-CDN), CONCENTRATION & KITAGAWA ===\n")
if (!exists("tranco", inherits = FALSE)) tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")

https <- tranco[tranco$https_reachable == 1 & !is.na(tranco$tranco_rank), ]

# 1. The 58-point gap: Managed-Edge / CDN vs. Non-CDN / Self-Hosted
edge   <- https[https$managed_edge == 1, ]
noncdn <- https[https$managed_edge == 0, ]
ci_edge   <- wilson_ci(sum(edge$pqc_std == 1), nrow(edge))
ci_noncdn <- wilson_ci(sum(noncdn$pqc_std == 1), nrow(noncdn))

cat(sprintf("Managed-Edge / CDN: %d / %d = %.2f%% (95%% CI %.2f%%–%.2f%%)\n",
            ci_edge$count, ci_edge$denom, 100 * ci_edge$rate, 100 * ci_edge$low, 100 * ci_edge$high))
cat(sprintf("Non-CDN / Self:     %d / %d = %.2f%% (95%% CI %.2f%%–%.2f%%)\n",
            ci_noncdn$count, ci_noncdn$denom, 100 * ci_noncdn$rate, 100 * ci_noncdn$low, 100 * ci_noncdn$high))
cat(sprintf("Difference:         %+.2f percentage points\n\n", 100 * (ci_edge$rate - ci_noncdn$rate)))

# 2. Top 8 providers by HTTPS volume
prov_counts <- sort(table(https$provider), decreasing = TRUE)
top_provs <- names(prov_counts)[1:8]
tot_https <- nrow(https)
tot_pqc   <- sum(https$pqc_std == 1)

prov_tbl <- do.call(rbind, lapply(top_provs, function(p) {
  sub <- https[https$provider == p, ]
  k <- sum(sub$pqc_std == 1)
  data.frame(
    provider       = p,
    https          = nrow(sub),
    share_https    = round(100 * nrow(sub) / tot_https, 2),
    pqc            = k,
    share_of_pqc   = round(100 * k / tot_pqc, 2),
    pqc_rate_pct   = round(100 * k / nrow(sub), 2),
    median_rank    = round(median(sub$tranco_rank)),
    stringsAsFactors = FALSE
  )
}))
print(prov_tbl, row.names = FALSE)

# 3. ASN concentration: Top-10 ASN share and Herfindahl-Hirschman Index (HHI)
asn_https <- sort(table(https$asn[!is.na(https$asn)]), decreasing = TRUE)
asn_pqc   <- sort(table(https$asn[!is.na(https$asn) & https$pqc_std == 1]), decreasing = TRUE)
hhi_https <- sum((as.numeric(asn_https) / tot_https)^2)
hhi_pqc   <- sum((as.numeric(asn_pqc) / tot_pqc)^2)
cat(sprintf("\nTop-10 ASN share: %.2f%% of HTTPS (HHI = %.4f) vs. %.2f%% of PQC (HHI = %.4f)\n",
            100 * sum(asn_https[1:10]) / tot_https, hhi_https,
            100 * sum(asn_pqc[1:10]) / tot_pqc, hhi_pqc))

# 4. Stratified rank curves: Managed-Edge vs. Non-CDN across Tranco bins
cat("\nStratified PQC rate by rank bin (Managed-Edge vs. Non-CDN):\n")
bin_order <- c("1-100", "101-1k", "1k-10k", "10k-50k",
               "50k-100k", "100k-250k", "250k-500k", "500k-1M")
strat_tbl <- do.call(rbind, lapply(bin_order, function(b) {
  me <- https[https$tranco_bin == b & https$managed_edge == 1, ]
  nc <- https[https$tranco_bin == b & https$managed_edge == 0, ]
  data.frame(
    rank_bin     = b,
    edge_n       = nrow(me),
    edge_pqc_pct = round(100 * mean(me$pqc_std == 1), 2),
    noncdn_n     = nrow(nc),
    noncdn_pct   = round(100 * mean(nc$pqc_std == 1), 2),
    stringsAsFactors = FALSE
  )
}))
print(strat_tbl, row.names = FALSE)

# 5. Kitagawa two-factor decomposition: Top-1k vs. Bottom-500k
top1k  <- https[https$tranco_rank >= 1 & https$tranco_rank <= 1000, ]
bot500 <- https[https$tranco_rank >= 500001 & https$tranco_rank <= 1000000, ]
kit <- kitagawa_decomp(top1k$provider, top1k$pqc_std, bot500$provider, bot500$pqc_std)
cat(sprintf("\nKitagawa decomposition (Top-1k %.2f%% vs. Bottom-500k %.2f%%, gap = %+.2f pp):\n",
            100 * kit$high_rate, 100 * kit$low_rate, 100 * kit$total_gap))
cat(sprintf("  Provider-mix (composition) effect: %+.2f pp (%.1f%% of gap)\n",
            100 * kit$composition_effect, 100 * kit$composition_share))
cat(sprintf("  Within-provider (rate) effect:     %+.2f pp (%.1f%% of gap)\n",
            100 * kit$rate_effect, 100 * kit$rate_share))

pqc_cleanup("https", "edge", "noncdn", "top1k", "bot500", "asn_https", "asn_pqc")
