#!/usr/bin/env Rscript
# 06_crux_sampling_frame.R — Lesson 6: Sampling Frames & Measurement Validity.
# Compares Tranco composite rankings against real Chrome user visit tiers (CrUX)
# by combining Tranco-CrUX overlaps with crux-top10k-delta-r.csv.gz.

if (!exists("read_pqc_csv")) {
  args <- commandArgs(trailingOnly = FALSE)
  f <- sub("^--file=", "", grep("^--file=", args, value = TRUE))
  source(file.path(if (length(f)) dirname(normalizePath(f[1])) else ".", "00_helpers.R"))
}

cat("=== SNIPPET 06: CRUX REAL-USER TIERS (SAMPLING-FRAME ROBUSTNESS) ===\n")
if (!exists("tranco", inherits = FALSE)) tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")
delta <- read_pqc_csv("crux-top10k-delta-r.csv.gz")

# Combine Tranco domains that appear in CrUX with the 3,205 CrUX Top-10k origins
# that were missing from Tranco (avoiding any duplicate domains).
cols <- c("domain", "crux_rank", "crux_bin", "https_reachable", "tls13_capable",
          "pqc_std", "managed_edge")
tr_in_crux <- tranco[!is.na(tranco$crux_rank) & tranco$crux_rank > 0, cols]
delta_new  <- delta[!(delta$domain %in% tranco$domain) & !is.na(delta$crux_rank) & delta$crux_rank > 0, cols]
crux_all   <- rbind(tr_in_crux, delta_new)

cat(sprintf("Tranco-CrUX overlap: %d | CrUX Top-10k delta added: %d | Combined: %d\n\n",
            nrow(tr_in_crux), nrow(delta_new), nrow(crux_all)))

tier_order <- c("Top 1k", "1k-5k", "5k-10k", "10k-50k",
                "50k-100k", "100k-500k", "500k-1M")

tier_tbl <- do.call(rbind, lapply(tier_order, function(tier) {
  sub <- crux_all[crux_all$crux_bin == tier, ]
  https <- sub[sub$https_reachable == 1, ]
  ci <- wilson_ci(sum(https$pqc_std == 1), nrow(https))
  data.frame(
    crux_tier = tier,
    listed    = nrow(sub),
    https     = nrow(https),
    pqc       = ci$count,
    pqc_pct   = round(100 * ci$rate, 2),
    ci_low    = round(100 * ci$low, 2),
    ci_high   = round(100 * ci$high, 2),
    edge_pct  = round(100 * mean(https$managed_edge == 1), 1),
    stringsAsFactors = FALSE
  )
}))
print(tier_tbl, row.names = FALSE)

# Nonparametric correlation & trend on CrUX real-user tiers
ch <- crux_all[crux_all$https_reachable == 1, ]
sp <- suppressWarnings(cor.test(log10(ch$crux_rank), ch$pqc_std, method = "spearman"))
r1 <- as.numeric(ch$crux_rank[ch$pqc_std == 1])
r0 <- as.numeric(ch$crux_rank[ch$pqc_std == 0])
mw <- wilcox.test(r0, r1, exact = FALSE, correct = FALSE)
auroc <- as.numeric(mw$statistic) / (as.numeric(length(r1)) * as.numeric(length(r0)))
ca <- cochran_armitage(tier_tbl$pqc, tier_tbl$https)

cat(sprintf("\nCrUX HTTPS (n=%d): Spearman rho = %+.4f (p = %.3e), AUROC = %.4f, CA trend Z = %+.2f\n",
            nrow(ch), sp$estimate, sp$p.value, auroc, ca$z))
cat("Compare with Tranco HTTPS (full 1M: rho = +0.0409, AUROC = 0.4750) -> sign FLIPS, magnitude stays tiny!\n")

pqc_cleanup("delta", "tr_in_crux", "delta_new", "crux_all", "ch", "r1", "r0", "mw")
