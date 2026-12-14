#!/usr/bin/env Rscript
# 05_logistic_regression_clustered.R — Lesson 5: Logistic Regression & Clustering.
# Compares naive standard errors (assuming 869,385 independent domains) against
# ASN-clustered Huber-White standard errors (recognizing that one CDN operator flips
# one switch for hundreds of thousands of sites at once).

if (!exists("read_pqc_csv")) {
  args <- commandArgs(trailingOnly = FALSE)
  f <- sub("^--file=", "", grep("^--file=", args, value = TRUE))
  source(file.path(if (length(f)) dirname(normalizePath(f[1])) else ".", "00_helpers.R"))
}

cat("=== SNIPPET 05: LOGISTIC REGRESSION (NAIVE vs ASN-CLUSTERED SEs) ===\n")
if (!exists("tranco", inherits = FALSE)) tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")

https <- tranco[tranco$https_reachable == 1 & !is.na(tranco$tranco_rank), ]
https$cluster_id <- ifelse(!is.na(https$asn) & https$asn > 0,
                           paste0("AS", https$asn),
                           paste0("IP:", https$ip))

# Helper to lump infrequent levels into a reference category so models match
# our main study specification cleanly.
keep_top_levels <- function(x, ref, max_k, min_n) {
  x <- ifelse(is.na(x) | x == "", ref, x)
  tab <- sort(table(x), decreasing = TRUE)
  keep <- setdiff(names(tab[tab >= min_n]), ref)
  keep <- head(keep, max_k)
  factor(ifelse(x %in% keep, x, ref), levels = c(ref, keep))
}

https$prov_f <- keep_top_levels(https$provider, "non-cdn", 12, 25)
https$tld_f  <- keep_top_levels(https$tld,      "com",     10, 50)
https$ca_f   <- keep_top_levels(https$ca_norm,  "other",    8, 50)

# Model 1: Unadjusted PQC ~ log10(rank)
m1 <- glm(pqc_std ~ log10_tranco_rank, data = https, family = binomial())
s1 <- clustered_glm_summary(m1, https$cluster_id)
pqc_cleanup("m1")

# Model 2: Adjusted for Provider + TLD + Certificate Authority
m2 <- glm(pqc_std ~ log10_tranco_rank + prov_f + tld_f + ca_f,
          data = https, family = binomial())
s2 <- clustered_glm_summary(m2, https$cluster_id)
pqc_cleanup("m2")

# Model 3: Non-CDN / Self-Hosted websites only
nc <- https[https$managed_edge == 0, ]
nc$tld_f <- keep_top_levels(nc$tld,     "com",   10, 50)
nc$ca_f  <- keep_top_levels(nc$ca_norm, "other",  8, 50)
m3 <- glm(pqc_std ~ log10_tranco_rank + tld_f + ca_f,
          data = nc, family = binomial())
s3 <- clustered_glm_summary(m3, nc$cluster_id)
pqc_cleanup("m3", "nc")

# Model 4: TLS 1.3-capable websites only (adjusted)
t13 <- https[https$tls13_capable == 1, ]
t13$prov_f <- keep_top_levels(t13$provider, "non-cdn", 12, 25)
t13$tld_f  <- keep_top_levels(t13$tld,      "com",     10, 50)
t13$ca_f   <- keep_top_levels(t13$ca_norm,  "other",    8, 50)
m4 <- glm(pqc_std ~ log10_tranco_rank + prov_f + tld_f + ca_f,
          data = t13, family = binomial())
s4 <- clustered_glm_summary(m4, t13$cluster_id)
pqc_cleanup("m4", "t13", "https")

pick_rank <- function(lbl, tbl) {
  r <- tbl[tbl$term == "log10_tranco_rank", ]
  naive_p <- 2 * pnorm(-abs(r$beta / r$naive_se))
  data.frame(
    model         = lbl,
    clusters      = r$clusters,
    beta          = round(r$beta, 4),
    odds_ratio    = round(r$odds_ratio, 4),
    naive_se      = round(r$naive_se, 4),
    naive_p       = sprintf("%.2e", naive_p),
    cluster_se    = round(r$cluster_se, 4),
    se_inflation  = sprintf("%.1fx", r$se_inflation),
    cluster_p     = round(r$cluster_p, 4),
    or_95_ci      = sprintf("%.4f–%.4f", r$or_ci_low, r$or_ci_high),
    stringsAsFactors = FALSE
  )
}

summary_tbl <- rbind(
  pick_rank("1. Unadjusted (HTTPS)",           s1),
  pick_rank("2. Adjusted +Prov/TLD/CA (HTTPS)", s2),
  pick_rank("3. Non-CDN only (+TLD/CA)",       s3),
  pick_rank("4. Adjusted TLS 1.3 only",        s4)
)
print(summary_tbl, row.names = FALSE)

cat("\nSelected provider odds ratios from Model 2 (reference = non-cdn):\n")
prov_rows <- s2[grepl("^prov_f", s2$term), ]
prov_rows$term <- sub("^prov_f", "", prov_rows$term)
prov_rows$odds_ratio <- round(prov_rows$odds_ratio, 2)
prov_rows$cluster_z  <- round(prov_rows$cluster_z, 2)
prov_rows$cluster_p  <- sprintf("%.2e", prov_rows$cluster_p)
print(prov_rows[prov_rows$term %in% c("cloudflare", "fastly", "imperva", "google", "aws", "azure", "akamai", "alibaba"),
                c("term", "odds_ratio", "cluster_z", "cluster_p")], row.names = FALSE)
