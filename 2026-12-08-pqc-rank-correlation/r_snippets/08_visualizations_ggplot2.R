#!/usr/bin/env Rscript
# 08_visualizations_ggplot2.R — Optional starter plots in ggplot2.
# Generates three beginner-friendly PNG charts summarizing the story:
#   1. Tranco vs. CrUX PQC rate across popularity tiers (with 95% Wilson CIs)
#   2. The Confounder Revealed: Managed-Edge/CDN vs. Non-CDN across Tranco rank bins
#   3. Top 8 Providers: HTTPS volume vs. PQC readiness rate

if (!requireNamespace("ggplot2", quietly = TRUE)) {
  stop("ggplot2 is required for 08_visualizations_ggplot2.R (install.packages('ggplot2'))")
}
library(ggplot2)

if (!exists("read_pqc_csv")) {
  args <- commandArgs(trailingOnly = FALSE)
  f <- sub("^--file=", "", grep("^--file=", args, value = TRUE))
  source(file.path(if (length(f)) dirname(normalizePath(f[1])) else ".", "00_helpers.R"))
}

plot_dir <- Sys.getenv("PQC_PLOT_DIR", unset = "/home/fr0g/pqc-work/report/charts")
dir.create(plot_dir, recursive = TRUE, showWarnings = FALSE)

if (!exists("tranco", inherits = FALSE)) tranco <- read_pqc_csv("tranco-top1m-r.csv.gz")
https <- tranco[tranco$https_reachable == 1 & !is.na(tranco$tranco_rank), ]

# Chart 1: Tranco rank bins with 95% Wilson CIs (shows CI width shrinking with n)
bin_order <- c("1-100", "101-1k", "1k-10k", "10k-50k",
               "50k-100k", "100k-250k", "250k-500k", "500k-1M")
b1 <- do.call(rbind, lapply(bin_order, function(b) {
  sub <- https[https$tranco_bin == b, ]
  ci <- wilson_ci(sum(sub$pqc_std == 1), nrow(sub))
  data.frame(bin = factor(b, levels = bin_order),
             pct = 100 * ci$rate, lo = 100 * ci$low, hi = 100 * ci$high)
}))

p1 <- ggplot(b1, aes(x = bin, y = pct, group = 1)) +
  geom_ribbon(aes(ymin = lo, ymax = hi), fill = "#2b6cb0", alpha = 0.2) +
  geom_line(color = "#2b6cb0", linewidth = 1.1) +
  geom_point(color = "#2b6cb0", size = 2.8) +
  coord_cartesian(ylim = c(45, 80)) +
  labs(
    title = "Plot Twist: Less Popular Tranco Sites Are Slightly More PQC-Ready",
    subtitle = "Standard FIPS 203 ML-KEM rate among 869,385 HTTPS domains (shaded = 95% Wilson CI)",
    x = "Tranco Popularity Rank Bin (Most Popular -> Least Popular)",
    y = "PQC-Ready HTTPS Domains (%)"
  ) +
  theme_minimal(base_size = 12) +
  theme(axis.text.x = element_text(angle = 30, hjust = 1))

ggsave(file.path(plot_dir, "01_tranco_rank_bins.png"), p1, width = 8.5, height = 5, dpi = 150)

# Chart 2: Confounder Revealed — Managed-Edge/CDN vs. Non-CDN
b2 <- do.call(rbind, lapply(bin_order, function(b) {
  rbind(
    {
      sub <- https[https$tranco_bin == b & https$managed_edge == 1, ]
      ci <- wilson_ci(sum(sub$pqc_std == 1), nrow(sub))
      data.frame(bin = factor(b, levels = bin_order), group = "Managed-Edge / CDN",
                 pct = 100 * ci$rate, lo = 100 * ci$low, hi = 100 * ci$high)
    },
    {
      sub <- https[https$tranco_bin == b & https$managed_edge == 0, ]
      ci <- wilson_ci(sum(sub$pqc_std == 1), nrow(sub))
      data.frame(bin = factor(b, levels = bin_order), group = "Non-CDN / Self-Hosted",
                 pct = 100 * ci$rate, lo = 100 * ci$low, hi = 100 * ci$high)
    }
  )
}))

p2 <- ggplot(b2, aes(x = bin, y = pct, color = group, fill = group, group = group)) +
  geom_ribbon(aes(ymin = lo, ymax = hi), alpha = 0.15, color = NA) +
  geom_line(linewidth = 1.1) +
  geom_point(size = 2.6) +
  ylim(0, 100) +
  scale_color_manual(values = c("Managed-Edge / CDN" = "#2f855a", "Non-CDN / Self-Hosted" = "#c53030")) +
  scale_fill_manual(values  = c("Managed-Edge / CDN" = "#2f855a", "Non-CDN / Self-Hosted" = "#c53030")) +
  labs(
    title = "The Real Driver Is Infrastructure (58-Point Gap), Not Popularity",
    subtitle = "Managed-Edge/CDN (86.5%) vs. Non-CDN/Self-Hosted (28.4%) across Tranco ranks",
    x = "Tranco Popularity Rank Bin",
    y = "PQC-Ready HTTPS Domains (%)",
    color = "Hosting Architecture", fill = "Hosting Architecture"
  ) +
  theme_minimal(base_size = 12) +
  theme(axis.text.x = element_text(angle = 30, hjust = 1), legend.position = "bottom")

ggsave(file.path(plot_dir, "02_cdn_vs_noncdn_confounder.png"), p2, width = 8.5, height = 5.2, dpi = 150)

# Chart 3: Top 8 Providers by HTTPS volume
top_p <- names(sort(table(https$provider), decreasing = TRUE))[1:8]
b3 <- do.call(rbind, lapply(top_p, function(p) {
  sub <- https[https$provider == p, ]
  data.frame(provider = p, https_k = nrow(sub) / 1000, pct = 100 * mean(sub$pqc_std == 1))
}))
b3$provider <- factor(b3$provider, levels = b3$provider[order(b3$pct)])

p3 <- ggplot(b3, aes(x = provider, y = pct, fill = provider == "cloudflare")) +
  geom_col(show.legend = FALSE) +
  geom_text(aes(label = sprintf("%.1f%% (%.0fk)", pct, https_k)), hjust = -0.1, size = 3.6) +
  coord_flip() +
  ylim(0, 118) +
  scale_fill_manual(values = c("TRUE" = "#dd6b20", "FALSE" = "#4a5568")) +
  labs(
    title = "PQC Readiness by Top Hosting / CDN Provider",
    subtitle = "Cloudflare alone accounts for 65.9% of all PQC-ready websites in Tranco Top-1M",
    x = NULL, y = "PQC-Ready Share of Provider's HTTPS Domains (%)"
  ) +
  theme_minimal(base_size = 12)

ggsave(file.path(plot_dir, "03_top_providers_pqc.png"), p3, width = 8.5, height = 5, dpi = 150)
cat(sprintf("Saved 3 charts to %s\n", plot_dir))
pqc_cleanup("https")
