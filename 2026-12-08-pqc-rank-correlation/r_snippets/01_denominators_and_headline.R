#!/usr/bin/env Rscript
# 01_denominators_and_headline.R — Lesson 1: Why the denominator comes first.
# Computes the three headline PQC readiness rates (of all listed, of HTTPS-reachable,
# and of TLS 1.3-capable) plus the outcome breakdown and Wilson 95% CIs.

if (!exists("read_pqc_csv")) {
  args <- commandArgs(trailingOnly = FALSE)
  f <- sub("^--file=", "", grep("^--file=", args, value = TRUE))
  source(file.path(if (length(f)) dirname(normalizePath(f[1])) else ".", "00_helpers.R"))
}

cat("=== SNIPPET 01: DENOMINATORS & HEADLINE PQC RATES ===\n")
if (!exists("tranco", inherits = FALSE)) tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")

n_listed <- nrow(tranco)
n_https  <- sum(tranco$https_reachable == 1)
n_tls13  <- sum(tranco$tls13_capable == 1)
n_pqc    <- sum(tranco$pqc_std == 1)
n_draft  <- sum(tranco$pqc_draft_only == 1)
n_intol  <- sum(tranco$pqc_ch_intolerant == 1)

headline <- rbind(
  cbind(denominator = "All listed domains (Tranco 1M)", wilson_ci(n_pqc, n_listed)),
  cbind(denominator = "HTTPS-reachable domains",        wilson_ci(n_pqc, n_https)),
  cbind(denominator = "TLS 1.3-capable domains",        wilson_ci(n_pqc, n_tls13))
)
headline$pct      <- sprintf("%.2f%%", 100 * headline$rate)
headline$ci_95    <- sprintf("%.2f%%–%.2f%%", 100 * headline$low, 100 * headline$high)

print(headline[, c("denominator", "count", "denom", "pct", "ci_95")], row.names = FALSE)

cat(sprintf("\nReachability: %d / %d (%.2f%%) answered HTTPS; %d / %d (%.2f%% of HTTPS) spoke TLS 1.3.\n",
            n_https, n_listed, 100 * n_https / n_listed,
            n_tls13, n_https, 100 * n_tls13 / n_https))
cat(sprintf("Legacy Kyber draft only (0x6399): %d (%.3f%% of HTTPS)\n",
            n_draft, 100 * n_draft / n_https))
intol_ci <- wilson_ci(n_intol, n_https)
cat(sprintf("PQC ClientHello intolerant:       %d (%.3f%%, 95%% CI %.3f%%–%.3f%% of HTTPS)\n",
            n_intol, 100 * intol_ci$rate, 100 * intol_ci$low, 100 * intol_ci$high))

cat("\nOutcome class counts (top 8):\n")
oc <- sort(table(tranco$eff_class), decreasing = TRUE)
oc_df <- data.frame(
  outcome = names(oc)[1:8],
  domains = as.integer(oc)[1:8],
  pct_listed = sprintf("%.2f%%", 100 * as.integer(oc)[1:8] / n_listed)
)
print(oc_df, row.names = FALSE)
