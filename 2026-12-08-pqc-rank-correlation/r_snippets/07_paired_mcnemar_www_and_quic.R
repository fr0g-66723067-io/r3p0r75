#!/usr/bin/env Rscript
# 07_paired_mcnemar_www_and_quic.R — Lesson 7: Paired Data & McNemar's Test.
# Uses two 25,000-domain stratified calibration datasets to measure:
#   (A) Apex vs. www.<domain> measurement bias (www-calib-25k-r.csv.gz)
#   (B) TCP/443 vs. QUIC/HTTP3 (UDP/443) parity (quic-calib-25k-r.csv.gz)

if (!exists("read_pqc_csv")) {
  args <- commandArgs(trailingOnly = FALSE)
  f <- sub("^--file=", "", grep("^--file=", args, value = TRUE))
  source(file.path(if (length(f)) dirname(normalizePath(f[1])) else ".", "00_helpers.R"))
}

cat("=== SNIPPET 07: PAIRED COMPARISONS & MCNEMAR'S TEST ===\n")

# --- Part A: Apex vs. www. (25,000 stratified domains) ---
cal <- read_pqc_csv("www-calib-25k-r.csv.gz")
both_www <- cal[cal$both_reachable == 1, ]
tab_www <- table(apex_pqc = both_www$apex_pqc_std, www_pqc = both_www$www_pqc_std)
mc_www <- mcnemar.test(tab_www)

apex_ci   <- wilson_ci(sum(cal$apex_pqc_std == 1), sum(cal$apex_https == 1))
either_h  <- (cal$apex_https == 1) | (cal$www_https == 1)
either_p  <- (cal$apex_pqc_std == 1) | (cal$www_pqc_std == 1)
either_ci <- wilson_ci(sum(either_p & either_h), sum(either_h))
disc_ci   <- wilson_ci(sum(both_www$pqc_discordant == 1), nrow(both_www))

cat("\n[A] Apex vs. www. paired 2x2 table (n = ", nrow(both_www), " dual-reachable):\n", sep = "")
print(tab_www)
cat(sprintf("Discordance rate:     %.2f%% (95%% CI %.2f%%–%.2f%%)\n",
            100 * disc_ci$rate, 100 * disc_ci$low, 100 * disc_ci$high))
cat(sprintf("McNemar chi-squared:  %.2f (p = %.3e)\n", mc_www$statistic, mc_www$p.value))
cat(sprintf("Apex-only PQC rate:   %.2f%% vs. Either-host PQC rate: %.2f%% (lift = %+.2f pp)\n",
            100 * apex_ci$rate, 100 * either_ci$rate, 100 * (either_ci$rate - apex_ci$rate)))
pqc_cleanup("cal", "both_www", "either_h", "either_p")

# --- Part B: TCP/443 vs. QUIC/HTTP3 (UDP/443) (25,000 stratified domains) ---
qdf <- read_pqc_csv("quic-calib-25k-r.csv.gz")
q_reach <- qdf[qdf$quic_reachable == 1, ]
q_pqc_ci   <- wilson_ci(sum(q_reach$quic_pqc_std == 1), nrow(q_reach))
q_intol_ci <- wilson_ci(sum(q_reach$quic_pqc_intolerant == 1), nrow(q_reach))

both_q <- qdf[qdf$both_tcp_quic == 1, ]
tab_q <- table(tcp_pqc = both_q$tcp_pqc_std, quic_pqc = both_q$quic_pqc_std)
mc_q <- mcnemar.test(tab_q)

agree_pct <- 100 * mean(both_q$tcp_pqc_std == both_q$quic_pqc_std)
down_ci   <- wilson_ci(sum(both_q$tcp_pqc_quic_downgrade == 1), sum(both_q$tcp_pqc_std == 1))

cat("\n[B] TCP/443 vs. QUIC/HTTP3 paired 2x2 table (n = ", nrow(both_q), " dual-reachable):\n", sep = "")
print(tab_q)
cat(sprintf("QUIC reachable: %d | QUIC PQC: %.2f%% (95%% CI %.2f%%–%.2f%%) | QUIC intolerant: %.2f%%\n",
            nrow(q_reach), 100 * q_pqc_ci$rate, 100 * q_pqc_ci$low, 100 * q_pqc_ci$high,
            100 * q_intol_ci$rate))
cat(sprintf("Exact TCP/QUIC agreement: %.2f%% | TCP->QUIC downgrade rate: %.3f%% (%d / %d)\n",
            agree_pct, 100 * down_ci$rate, down_ci$count, down_ci$denom))
cat(sprintf("McNemar chi-squared:      %.2f (p = %.3e)\n", mc_q$statistic, mc_q$p.value))
pqc_cleanup("qdf", "q_reach", "both_q")
