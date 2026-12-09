#!/usr/bin/env Rscript
# 02_rank_bins_and_ci_width.R — Lesson 2: Proportions, sample size, and Wilson 95% CIs.
# Groups Tranco Top-1M into 8 popularity tiers and 10 equal-size deciles, showing
# how CI width shrinks with sample size and why the raw curve slopes upward in the tail.

if (!exists("read_pqc_csv")) {
  args <- commandArgs(trailingOnly = FALSE)
  f <- sub("^--file=", "", grep("^--file=", args, value = TRUE))
  source(file.path(if (length(f)) dirname(normalizePath(f[1])) else ".", "00_helpers.R"))
}

cat("=== SNIPPET 02: TRANCO RANK BINS, DECILES & WILSON 95% CIs ===\n")
if (!exists("tranco", inherits = FALSE)) tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")

bin_order <- c("1-100", "101-1k", "1k-10k", "10k-50k",
               "50k-100k", "100k-250k", "250k-500k", "500k-1M")

rows <- lapply(bin_order, function(b) {
  sub <- tranco[tranco$tranco_bin == b, ]
  https <- sub[sub$https_reachable == 1, ]
  ci <- wilson_ci(sum(https$pqc_std == 1), nrow(https))
  data.frame(
    rank_bin     = b,
    listed       = nrow(sub),
    https        = nrow(https),
    pqc          = ci$count,
    pqc_pct      = round(100 * ci$rate, 2),
    ci_low       = round(100 * ci$low, 2),
    ci_high      = round(100 * ci$high, 2),
    ci_width_pp  = round(100 * (ci$high - ci$low), 2),
    edge_pct     = round(100 * mean(https$managed_edge == 1), 1),
    stringsAsFactors = FALSE
  )
})
bin_tbl <- do.call(rbind, rows)

# Compare each of the top 7 bins against the bottom bin (500k-1M) using
# a pooled two-proportion z-test with Holm-Bonferroni multiplicity correction.
bot <- bin_tbl[nrow(bin_tbl), ]
z_vals <- rep(NA_real_, nrow(bin_tbl))
p_vals <- rep(NA_real_, nrow(bin_tbl))
for (i in seq_len(nrow(bin_tbl) - 1)) {
  res <- two_prop_z(bin_tbl$pqc[i], bin_tbl$https[i], bot$pqc, bot$https)
  z_vals[i] <- res$z
  p_vals[i] <- res$p
}
bin_tbl$z_vs_bottom <- round(z_vals, 2)
bin_tbl$p_holm <- p.adjust(p_vals, method = "holm")

print(bin_tbl, row.names = FALSE)

cat("\nEqual-size deciles (D1 = ranks 1..100k, D10 = ranks 900k+1..1M):\n")
dec_order <- paste0("D", 1:10)
dec_rows <- lapply(dec_order, function(d) {
  https <- tranco[tranco$tranco_decile == d & tranco$https_reachable == 1, ]
  ci <- wilson_ci(sum(https$pqc_std == 1), nrow(https))
  data.frame(
    decile   = d,
    https    = nrow(https),
    pqc      = ci$count,
    pqc_pct  = round(100 * ci$rate, 2),
    edge_pct = round(100 * mean(https$managed_edge == 1), 1),
    stringsAsFactors = FALSE
  )
})
print(do.call(rbind, dec_rows), row.names = FALSE)
