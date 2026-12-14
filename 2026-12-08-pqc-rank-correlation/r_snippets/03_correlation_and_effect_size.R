#!/usr/bin/env Rscript
# 03_correlation_and_effect_size.R — Lesson 3: Significance vs. Effect Size.
# Computes Spearman rank correlation, Mann-Whitney U / AUROC (probability of
# superiority), median ranks, and the Cochran-Armitage trend test.

if (!exists("read_pqc_csv")) {
  args <- commandArgs(trailingOnly = FALSE)
  f <- sub("^--file=", "", grep("^--file=", args, value = TRUE))
  source(file.path(if (length(f)) dirname(normalizePath(f[1])) else ".", "00_helpers.R"))
}

cat("=== SNIPPET 03: CORRELATION, AUROC & EFFECT SIZE VS P-VALUE ===\n")
if (!exists("tranco", inherits = FALSE)) tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")

https <- tranco[tranco$https_reachable == 1 & !is.na(tranco$tranco_rank), ]

# 1. Spearman's rank correlation between log10(rank) and binary PQC readiness (0/1).
# Remember: rank 1 is MOST popular, so H1 ("more popular => more PQC") predicts NEGATIVE rho.
sp <- suppressWarnings(cor.test(https$log10_tranco_rank, https$pqc_std, method = "spearman"))

# 2. Mann-Whitney U test & AUROC = P(rank_PQC < rank_nonPQC).
# AUROC > 0.50 means PQC-ready sites tend to have lower (more popular) ranks.
# AUROC < 0.50 means PQC-ready sites tend to have higher (less popular) ranks.
r_pqc    <- as.numeric(https$tranco_rank[https$pqc_std == 1])
r_nonpqc <- as.numeric(https$tranco_rank[https$pqc_std == 0])
mw <- wilcox.test(r_nonpqc, r_pqc, exact = FALSE, correct = FALSE)
auroc <- as.numeric(mw$statistic) / (as.numeric(length(r_pqc)) * as.numeric(length(r_nonpqc)))
rank_biserial <- 2 * auroc - 1

# 3. Cochran-Armitage trend test across the 8 ordered log-rank bins.
bin_order <- c("1-100", "101-1k", "1k-10k", "10k-50k",
               "50k-100k", "100k-250k", "250k-500k", "500k-1M")
k_vec <- sapply(bin_order, function(b) sum(https$pqc_std == 1 & https$tranco_bin == b))
n_vec <- sapply(bin_order, function(b) sum(https$tranco_bin == b))
ca <- cochran_armitage(k_vec, n_vec)

cat(sprintf("HTTPS-reachable domains:    %d\n", nrow(https)))
cat(sprintf("Median rank (PQC-ready):    %s\n", format(round(median(r_pqc)), big.mark = ",")))
cat(sprintf("Median rank (non-PQC):      %s\n", format(round(median(r_nonpqc)), big.mark = ",")))
cat(sprintf("Spearman rho:               %+.4f (p = %.3e)\n", sp$estimate, sp$p.value))
cat(sprintf("AUROC P(rank_PQC < nonPQC): %.4f (rank-biserial r = %+.4f)\n", auroc, rank_biserial))
cat(sprintf("Cochran-Armitage trend Z:   %+.2f (p = %.3e)\n", ca$z, ca$p))

# Repeat for TLS 1.3-capable domains only (removing legacy TLS 1.2 servers).
tls13 <- https[https$tls13_capable == 1, ]
sp13 <- suppressWarnings(cor.test(tls13$log10_tranco_rank, tls13$pqc_std, method = "spearman"))
r13_1 <- as.numeric(tls13$tranco_rank[tls13$pqc_std == 1])
r13_0 <- as.numeric(tls13$tranco_rank[tls13$pqc_std == 0])
mw13 <- wilcox.test(r13_0, r13_1, exact = FALSE, correct = FALSE)
auroc13 <- as.numeric(mw13$statistic) / (as.numeric(length(r13_1)) * as.numeric(length(r13_0)))
cat(sprintf("\nTLS 1.3-only subset (n=%d): Spearman rho = %+.4f, AUROC = %.4f\n",
            nrow(tls13), sp13$estimate, auroc13))

pqc_cleanup("https", "tls13", "r_pqc", "r_nonpqc", "r13_1", "r13_0", "mw", "mw13")
