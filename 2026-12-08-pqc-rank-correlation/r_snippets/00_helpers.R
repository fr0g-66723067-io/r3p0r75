# 00_helpers.R — Shared base-R helper functions for the PQC statistics guide.
# Works with zero external packages required; automatically uses data.table::fread
# via gzip -dc if data.table is installed for fast (~2 second) loading of 1M rows.

pqc_data_dir <- function() {
  d <- Sys.getenv("PQC_DATA_DIR", unset = "/home/fr0g/pqc-work/r-datasets")
  if (!dir.exists(d)) {
    stop(sprintf("Dataset directory not found: %s (set PQC_DATA_DIR)", d))
  }
  d
}

PQC_TRANCO_COLS <- c(
  "domain", "tranco_rank", "log10_tranco_rank", "tranco_bin", "tranco_decile",
  "crux_rank", "crux_bin", "eff_class", "https_reachable", "tls13_capable",
  "pqc_std", "pqc_draft_only", "pqc_ch_intolerant", "ip", "asn",
  "provider", "managed_edge", "tld", "ca_norm"
)

read_pqc_csv <- function(filename, cols = NULL) {
  path <- file.path(pqc_data_dir(), filename)
  if (!file.exists(path)) {
    stop(sprintf("Dataset file not found: %s", path))
  }
  if (is.null(cols) && filename %in% c("tranco-top1m-r.csv.gz", "crux-top10k-delta-r.csv.gz")) {
    cols <- PQC_TRANCO_COLS
  }
  if (requireNamespace("data.table", quietly = TRUE)) {
    # Using gzip -dc avoids requiring the optional R.utils package.
    cmd <- sprintf("gzip -dc %s", shQuote(path))
    if (is.character(cols) && length(cols) > 0) {
      as.data.frame(data.table::fread(cmd = cmd, select = cols, showProgress = FALSE))
    } else {
      as.data.frame(data.table::fread(cmd = cmd, showProgress = FALSE))
    }
  } else {
    if (is.character(cols) && length(cols) > 0) {
      hdr <- names(read.csv(gzfile(path), nrows = 1, stringsAsFactors = FALSE))
      cc <- ifelse(hdr %in% cols, NA, "NULL")
      read.csv(gzfile(path), colClasses = cc, stringsAsFactors = FALSE)
    } else {
      read.csv(gzfile(path), stringsAsFactors = FALSE)
    }
  }
}

# Remove temporary objects in the caller's environment and trigger garbage collection.
pqc_cleanup <- function(..., envir = parent.frame()) {
  vars <- intersect(c(...), ls(envir = envir))
  if (length(vars) > 0) rm(list = vars, envir = envir)
  invisible(gc())
}

# Wilson 95% score confidence interval for a binary proportion (k successes in n trials).
# Unlike the textbook normal approximation (p +/- 1.96*SE), Wilson intervals stay
# valid near 0%, near 100%, and at small sample sizes.
wilson_ci <- function(k, n, conf = 0.95) {
  z <- qnorm(1 - (1 - conf) / 2)
  p <- ifelse(n > 0, k / n, NA_real_)
  z2 <- z^2
  denom <- 1 + z2 / n
  center <- (p + z2 / (2 * n)) / denom
  half <- (z * sqrt((p * (1 - p) + z2 / (4 * n)) / n)) / denom
  data.frame(
    count = k,
    denom = n,
    rate  = p,
    low   = pmax(0, center - half),
    high  = pmin(1, center + half)
  )
}

# Pooled two-proportion z-test comparing k1/n1 against k2/n2.
two_prop_z <- function(k1, n1, k2, n2) {
  p1 <- k1 / n1
  p2 <- k2 / n2
  pool <- (k1 + k2) / (n1 + n2)
  se <- sqrt(pool * (1 - pool) * (1 / n1 + 1 / n2))
  z <- ifelse(se > 0, (p1 - p2) / se, 0)
  p <- 2 * pnorm(-abs(z))
  list(z = z, p = p)
}

# Cochran-Armitage test for a linear trend across ordered binary bins.
# Negative Z means the proportion decreases as bin index increases (higher in top ranks).
cochran_armitage <- function(k_vec, n_vec, scores = seq_along(k_vec) - 1) {
  tot_n <- sum(n_vec)
  tot_k <- sum(k_vec)
  pbar <- tot_k / tot_n
  xbar <- sum(n_vec * scores) / tot_n
  p_i <- ifelse(n_vec > 0, k_vec / n_vec, 0)
  num <- sum(n_vec * (p_i - pbar) * (scores - xbar))
  var_t <- pbar * (1 - pbar) * sum(n_vec * (scores - xbar)^2)
  z <- if (var_t > 0) num / sqrt(var_t) else 0
  p <- 2 * pnorm(-abs(z))
  list(z = z, p = p)
}

# Base-R Liang-Zeger (Huber-White) cluster-robust standard errors for a logistic glm().
# Accounts for correlation among domains hosted by the same operator (ASN).
clustered_glm_summary <- function(fit, cluster_vec) {
  X <- model.matrix(fit)
  resid_resp <- residuals(fit, type = "response")
  scores <- X * resid_resp                  # per-row score vector (y_i - p_i) * x_i
  rm(X, resid_resp)
  U <- rowsum(scores, cluster_vec, reorder = FALSE)  # sum scores within each ASN cluster
  rm(scores)
  G <- nrow(U)
  bread <- vcov(fit)                        # inverse Fisher information H^-1
  meat <- crossprod(U)                      # sum_g (u_g u_g^T)
  rm(U)
  scale <- if (G > 1) G / (G - 1) else 1
  V_cl <- scale * (bread %*% meat %*% bread)

  beta <- coef(fit)
  naive_se <- sqrt(diag(bread))
  clust_se <- sqrt(pmax(diag(V_cl), 0))
  z_val <- beta / clust_se
  p_val <- 2 * pnorm(-abs(z_val))
  z_crit <- qnorm(0.975)

  data.frame(
    term         = names(beta),
    beta         = as.numeric(beta),
    odds_ratio   = exp(as.numeric(beta)),
    naive_se     = as.numeric(naive_se),
    cluster_se   = as.numeric(clust_se),
    se_inflation = as.numeric(clust_se / naive_se),
    cluster_z    = as.numeric(z_val),
    cluster_p    = as.numeric(p_val),
    or_ci_low    = exp(as.numeric(beta) - z_crit * as.numeric(clust_se)),
    or_ci_high   = exp(as.numeric(beta) + z_crit * as.numeric(clust_se)),
    clusters     = G,
    row.names    = NULL,
    stringsAsFactors = FALSE
  )
}

# Kitagawa two-factor decomposition: splits the rate gap (R_high - R_low) into
# a provider-mix (composition) effect and a within-provider (rate) effect.
kitagawa_decomp <- function(prov_high, y_high, prov_low, y_low) {
  all_p <- sort(unique(c(prov_high, prov_low)))
  n_hi <- length(y_high)
  n_lo <- length(y_low)
  r_hi_tot <- mean(y_high)
  r_lo_tot <- mean(y_low)
  gap <- r_hi_tot - r_lo_tot

  comp <- 0
  rate <- 0
  for (p in all_p) {
    m_hi <- prov_high == p
    m_lo <- prov_low == p
    s_hi <- sum(m_hi) / n_hi
    s_lo <- sum(m_lo) / n_lo
    r_hi <- if (any(m_hi)) mean(y_high[m_hi]) else 0
    r_lo <- if (any(m_lo)) mean(y_low[m_lo]) else 0
    comp <- comp + (s_hi - s_lo) * (r_hi + r_lo) / 2
    rate <- rate + (s_hi + s_lo) / 2 * (r_hi - r_lo)
  }
  list(
    high_n = n_hi, low_n = n_lo,
    high_rate = r_hi_tot, low_rate = r_lo_tot,
    total_gap = gap,
    composition_effect = comp,
    rate_effect = rate,
    composition_share = comp / gap,
    rate_share = rate / gap
  )
}

# Locate this script's directory when sourced or run via Rscript.
pqc_script_dir <- function() {
  args <- commandArgs(trailingOnly = FALSE)
  file_arg <- grep("^--file=", args, value = TRUE)
  if (length(file_arg) > 0) {
    return(dirname(normalizePath(sub("^--file=", "", file_arg[1]))))
  }
  "."
}
