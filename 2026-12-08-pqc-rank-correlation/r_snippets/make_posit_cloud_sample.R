#!/usr/bin/env Rscript
# make_posit_cloud_sample.R — Builds a deterministic, self-weighting stratified
# sample bundle sized for Posit Cloud's 1 GB RAM free tier (~400 MB peak RSS
# across all 7 calculation snippets + ggplot2, ~5.8 MB total compressed upload).
#
# Usage:
#   PQC_DATA_DIR=/home/fr0g/pqc-work/r-datasets \
#   PQC_OUT_DIR=/home/fr0g/pqc-work/r-datasets-posit-cloud \
#   Rscript r_snippets/make_posit_cloud_sample.R
#
# Optional env vars:
#   PQC_SAMPLE_FRAC  Sampling fraction across all strata (default: 0.15 = 150k rows)
#   PQC_SAMPLE_SEED  PRNG seed for reproducibility (default: 20261208)

src_dir <- Sys.getenv("PQC_DATA_DIR", unset = "/home/fr0g/pqc-work/r-datasets")
out_dir <- Sys.getenv("PQC_OUT_DIR",  unset = "/home/fr0g/pqc-work/r-datasets-posit-cloud")
frac    <- as.numeric(Sys.getenv("PQC_SAMPLE_FRAC", unset = "0.15"))
seed    <- as.integer(Sys.getenv("PQC_SAMPLE_SEED", unset = "20261208"))

if (!dir.exists(src_dir)) {
  stop(sprintf("Source dataset directory not found: %s", src_dir))
}
if (is.na(frac) || frac <= 0 || frac > 1) {
  stop("PQC_SAMPLE_FRAC must be in (0, 1]")
}
dir.create(out_dir, recursive = TRUE, showWarnings = FALSE)

# Exact 19 columns referenced by r_snippets/01..08 (down from 52 in the full export).
keep19 <- c(
  "domain", "tranco_rank", "log10_tranco_rank", "tranco_bin", "tranco_decile",
  "crux_rank", "crux_bin", "eff_class", "https_reachable", "tls13_capable",
  "pqc_std", "pqc_draft_only", "pqc_ch_intolerant", "ip", "asn",
  "provider", "managed_edge", "tld", "ca_norm"
)

use_dt <- requireNamespace("data.table", quietly = TRUE)

read_gz <- function(path, select = NULL) {
  if (use_dt) {
    if (is.null(select)) {
      data.table::fread(cmd = sprintf("gzip -dc %s", shQuote(path)), showProgress = FALSE)
    } else {
      data.table::fread(cmd = sprintf("gzip -dc %s", shQuote(path)), select = select, showProgress = FALSE)
    }
  } else {
    df <- read.csv(gzfile(path), stringsAsFactors = FALSE)
    if (!is.null(select)) df[, intersect(select, names(df)), drop = FALSE] else df
  }
}

write_gz <- function(df, path) {
  if (use_dt) {
    data.table::fwrite(df, path, compress = "gzip")
  } else {
    con <- gzfile(path, "w")
    on.exit(close(con), add = TRUE)
    write.csv(df, con, row.names = FALSE, na = "")
  }
}

stratified_sample <- function(df, strata_cols, frac, seed) {
  set.seed(seed)
  key <- do.call(paste, c(lapply(strata_cols, function(col) {
    v <- as.character(df[[col]])
    v[is.na(v) | v == ""] <- "<NA>"
    v
  }), sep = "|"))
  groups <- split(seq_len(nrow(df)), key)
  idx <- unlist(lapply(groups, function(g) {
    k <- max(1L, as.integer(round(length(g) * frac)))
    if (k >= length(g)) g else sample(g, k)
  }), use.names = FALSE)
  df[sort(idx), , drop = FALSE]
}

cat(sprintf("Building Posit Cloud bundle (frac=%.2f, seed=%d)\n", frac, seed))
cat(sprintf("  source: %s\n  output: %s\n", src_dir, out_dir))

# 1. Tranco Top-1M -> proportional stratified across (tranco_bin, tranco_decile)
tr_src <- file.path(src_dir, "tranco-top1m-r.csv.gz")
tr <- read_gz(tr_src, select = keep19)
tr_sub <- stratified_sample(tr, c("tranco_bin", "tranco_decile"), frac, seed)
tr_out <- file.path(out_dir, "tranco-top1m-r.csv.gz")
write_gz(tr_sub, tr_out)
cat(sprintf("  tranco-top1m-r.csv.gz:      %7d -> %7d rows (%.2f MB)\n",
            nrow(tr), nrow(tr_sub), file.size(tr_out) / 2^20))
rm(tr, tr_sub); invisible(gc())

# 2. CrUX Top-10k delta -> matched proportional stratified across crux_bin
#    (keeps the combined CrUX overlap + delta self-weighting in Snippet 06)
dx_src <- file.path(src_dir, "crux-top10k-delta-r.csv.gz")
dx <- read_gz(dx_src, select = keep19)
dx_sub <- stratified_sample(dx, c("crux_bin"), frac, seed + 1L)
dx_out <- file.path(out_dir, "crux-top10k-delta-r.csv.gz")
write_gz(dx_sub, dx_out)
cat(sprintf("  crux-top10k-delta-r.csv.gz: %7d -> %7d rows (%.2f MB)\n",
            nrow(dx), nrow(dx_sub), file.size(dx_out) / 2^20))
rm(dx, dx_sub); invisible(gc())

# 3. Copy the three small calibration files unchanged (all <= 0.71 MB)
for (f in c("www-calib-25k-r.csv.gz", "quic-calib-25k-r.csv.gz", "ipv6-aaaa-bound-r.csv.gz")) {
  s <- file.path(src_dir, f)
  if (file.exists(s)) {
    d <- file.path(out_dir, f)
    file.copy(s, d, overwrite = TRUE)
    cat(sprintf("  %-27s copied unchanged (%.2f MB)\n", paste0(f, ":"), file.size(d) / 2^20))
  }
}

# 4. Write README.txt & SHA256SUMS
readme_lines <- c(
  "Posit Cloud 1 GB RAM Dataset Bundle (PQC Rank-Correlation Study)",
  "================================================================",
  sprintf("Sampling fraction: %.0f%% proportional stratified across all (tranco_bin, tranco_decile) strata", 100 * frac),
  sprintf("PRNG seed:         %d", seed),
  "Columns retained:  19 analysis columns used by r_snippets/01..08 (down from 52)",
  "Self-weighting:    Yes — equal inclusion probability across every rank bin and decile;",
  "                   crux-top10k-delta-r.csv.gz is sampled at the exact same rate so",
  "                   Snippet 06 preserves CrUX tier proportions without weights.",
  "Calibration files: www-calib-25k-r.csv.gz, quic-calib-25k-r.csv.gz, ipv6-aaaa-bound-r.csv.gz",
  "                   are included unchanged (all <= 0.71 MB).",
  "",
  "Usage in Posit Cloud:",
  "  Sys.setenv(PQC_DATA_DIR = \"/cloud/project/r-datasets-posit-cloud\")",
  "  source(\"r_snippets/run_all.R\")"
)
writeLines(readme_lines, file.path(out_dir, "README.txt"))

# Compute SHA256SUMS if sha256sum is available
gz_files <- sort(list.files(out_dir, pattern = "\\.csv\\.gz$"))
if (nzchar(Sys.which("sha256sum")) && length(gz_files) > 0) {
  old_wd <- setwd(out_dir)
  on.exit(setwd(old_wd), add = TRUE)
  sums <- system2("sha256sum", gz_files, stdout = TRUE)
  writeLines(sums, "SHA256SUMS")
  setwd(old_wd)
}

tot_mb <- sum(file.size(file.path(out_dir, gz_files))) / 2^20
cat(sprintf("Done. Total compressed dataset size: %.2f MB\n", tot_mb))
