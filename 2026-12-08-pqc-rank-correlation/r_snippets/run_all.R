#!/usr/bin/env Rscript
# run_all.R — Executes every calculation snippet (01 through 07) in one session
# so the 1,000,000-row main CSV is loaded once and every number in
# INTRO_STATISTICS_GUIDE.md is reproduced end-to-end.

args <- commandArgs(trailingOnly = FALSE)
f <- sub("^--file=", "", grep("^--file=", args, value = TRUE))
here <- if (length(f)) dirname(normalizePath(f[1])) else "."

source(file.path(here, "00_helpers.R"))

scripts <- c(
  "01_denominators_and_headline.R",
  "02_rank_bins_and_ci_width.R",
  "03_correlation_and_effect_size.R",
  "04_confounding_cdn_and_kitagawa.R",
  "05_logistic_regression_clustered.R",
  "06_crux_sampling_frame.R",
  "07_paired_mcnemar_www_and_quic.R"
)

for (s in scripts) {
  cat("\n")
  source(file.path(here, s))
  invisible(gc())
}

pqc_cleanup("tranco")
cat("\n=== ALL 7 CALCULATION SNIPPETS COMPLETED SUCCESSFULLY ===\n")
