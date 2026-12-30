#!/usr/bin/env python3
"""Statistical primitives for the 2026-12-08 PQC TLS rank-correlation study.

Uses NumPy and SciPy for numerical stability and speed on N = 1,000,000 records.
No R, pandas, or statsmodels dependencies.
"""

from __future__ import annotations

import math
from typing import Iterable

import numpy as np
from scipy import stats as sp_stats


def wilson_ci(k: int, n: int, conf: float = 0.95) -> dict[str, float | int | None]:
    """Wilson score confidence interval for a binomial proportion k / n."""
    if n <= 0:
        return {"count": int(k), "denom": int(n), "rate": None, "low": None, "high": None}
    z = float(sp_stats.norm.ppf(1.0 - (1.0 - conf) / 2.0))
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return {
        "count": int(k),
        "denom": int(n),
        "rate": float(p),
        "low": float(max(0.0, center - half)),
        "high": float(min(1.0, center + half)),
    }


def clopper_pearson_ci(k: int, n: int, conf: float = 0.95) -> dict[str, float | None]:
    """Exact Clopper-Pearson binomial confidence interval via beta quantiles."""
    if n <= 0:
        return {"low": None, "high": None}
    alpha = 1.0 - conf
    lo = 0.0 if k <= 0 else float(sp_stats.beta.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k >= n else float(sp_stats.beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return {"low": lo, "high": hi}


def proportion_summary(k: int, n: int, conf: float = 0.95) -> dict[str, float | int | None]:
    """Wilson + Clopper-Pearson interval summary for k / n."""
    w = wilson_ci(k, n, conf=conf)
    cp = clopper_pearson_ci(k, n, conf=conf)
    w["exact_low"] = cp["low"]
    w["exact_high"] = cp["high"]
    w["ci_width_pp"] = (
        round(100.0 * (w["high"] - w["low"]), 4)
        if w["high"] is not None and w["low"] is not None
        else None
    )
    return w


def cohens_h(p1: float, p2: float) -> float:
    """Cohen's h effect size for two proportions."""
    p1 = min(1.0, max(0.0, float(p1)))
    p2 = min(1.0, max(0.0, float(p2)))
    return float(2.0 * (math.asin(math.sqrt(p1)) - math.asin(math.sqrt(p2))))


def two_prop_z(k1: int, n1: int, k2: int, n2: int) -> dict[str, float]:
    """Pooled two-proportion z-test comparing k1/n1 against k2/n2."""
    if n1 <= 0 or n2 <= 0:
        return {"z": 0.0, "p": 1.0}
    p1 = k1 / n1
    p2 = k2 / n2
    pool = (k1 + k2) / (n1 + n2)
    se = math.sqrt(max(0.0, pool * (1.0 - pool) * (1.0 / n1 + 1.0 / n2)))
    z = (p1 - p2) / se if se > 0.0 else 0.0
    p = float(2.0 * sp_stats.norm.sf(abs(z)))
    return {"z": float(z), "p": p}


def holm_adjust(p_values: list[float | None]) -> list[float | None]:
    """Holm-Bonferroni step-down adjusted p-values (preserving None slots)."""
    indexed = [(i, float(p)) for i, p in enumerate(p_values) if p is not None]
    m = len(indexed)
    out: list[float | None] = [None] * len(p_values)
    if m == 0:
        return out
    indexed.sort(key=lambda pair: pair[1])
    running_max = 0.0
    for rank_idx, (orig_idx, pval) in enumerate(indexed):
        adj = min(1.0, pval * (m - rank_idx))
        running_max = max(running_max, adj)
        out[orig_idx] = running_max
    return out


def cochran_armitage(
    k_vec: Iterable[int],
    n_vec: Iterable[int],
    scores: Iterable[float] | None = None,
) -> dict[str, float]:
    """Cochran-Armitage linear trend test across ordered binary strata."""
    k = np.asarray(list(k_vec), dtype=np.float64)
    n = np.asarray(list(n_vec), dtype=np.float64)
    s = np.arange(len(k), dtype=np.float64) if scores is None else np.asarray(list(scores), dtype=np.float64)
    tot_n = float(np.sum(n))
    if tot_n <= 0:
        return {"z": 0.0, "p": 1.0}
    tot_k = float(np.sum(k))
    pbar = tot_k / tot_n
    xbar = float(np.sum(n * s)) / tot_n
    p_i = np.divide(k, n, out=np.zeros_like(k), where=n > 0)
    num = float(np.sum(n * (p_i - pbar) * (s - xbar)))
    var_t = pbar * (1.0 - pbar) * float(np.sum(n * (s - xbar) ** 2))
    z = num / math.sqrt(var_t) if var_t > 0.0 else 0.0
    p = float(2.0 * sp_stats.norm.sf(abs(z)))
    return {"z": float(z), "p": p}


def spearman_and_auroc(ranks: np.ndarray, binary_outcome: np.ndarray) -> dict[str, float]:
    """Tie-aware Spearman rho(log10(rank), y), Mann-Whitney U, AUROC, and medians.

    AUROC = P(rank_PQC < rank_nonPQC) + 0.5 * P(tie).
    Values > 0.50 and negative Spearman rho indicate higher PQC among lower-rank
    (more popular) domains.
    """
    r = np.asarray(ranks, dtype=np.float64)
    y = np.asarray(binary_outcome, dtype=np.int8)
    n_tot = len(r)
    pos_mask = y == 1
    neg_mask = y == 0
    n1 = int(np.sum(pos_mask))
    n0 = int(np.sum(neg_mask))

    # Spearman rho between log10(rank) and binary y using exact average midranks
    avg_ranks = sp_stats.rankdata(r, method="average")
    rx_centered = avg_ranks - np.mean(avg_ranks)
    y_f = y.astype(np.float64)
    y_centered = y_f - np.mean(y_f)
    denom = math.sqrt(float(np.sum(rx_centered ** 2) * np.sum(y_centered ** 2)))
    rho = float(np.sum(rx_centered * y_centered) / denom) if denom > 0.0 else 0.0
    if abs(rho) < 1.0 and n_tot > 2:
        t_stat = rho * math.sqrt((n_tot - 2.0) / max(1e-300, 1.0 - rho * rho))
        sp_p = float(2.0 * sp_stats.t.sf(abs(t_stat), df=n_tot - 2))
    else:
        sp_p = 0.0

    # Exact tie-aware Mann-Whitney U for H1: P(rank_PQC < rank_nonPQC)
    # R1 = sum of midranks for PQC=1. Smaller rank => more popular => larger U_nonpqc.
    # U_pqc = R1 - n1*(n1+1)/2 counts pairs where rank_PQC > rank_nonPQC (+0.5 ties).
    # Therefore U_popular = n1*n0 - U_pqc counts pairs where rank_PQC < rank_nonPQC (+0.5 ties).
    r1_sum = float(np.sum(avg_ranks[pos_mask]))
    u_larger = r1_sum - (n1 * (n1 + 1.0)) / 2.0
    u_popular = (n1 * n0) - u_larger
    auroc = u_popular / (n1 * n0) if (n1 > 0 and n0 > 0) else 0.5
    rank_biserial = 2.0 * auroc - 1.0

    # Exact tie-corrected variance for Mann-Whitney U
    _, tie_counts = np.unique(r, return_counts=True)
    tie_term = float(np.sum(tie_counts.astype(np.float64) ** 3 - tie_counts.astype(np.float64)))
    var_u = (n1 * n0 / 12.0) * ((n_tot + 1.0) - tie_term / (n_tot * (n_tot - 1.0))) if n_tot > 1 else 0.0
    mean_u = (n1 * n0) / 2.0
    mw_z = (u_popular - mean_u) / math.sqrt(var_u) if var_u > 0.0 else 0.0
    mw_p = float(2.0 * sp_stats.norm.sf(abs(mw_z)))

    return {
        "spearman_rho": float(rho),
        "spearman_p": float(sp_p),
        "auroc": float(auroc),
        "rank_biserial": float(rank_biserial),
        "mann_whitney_u": float(u_popular),
        "mann_whitney_z": float(mw_z),
        "mann_whitney_p": float(mw_p),
        "median_rank_pqc": float(np.median(r[pos_mask])) if n1 > 0 else None,
        "median_rank_non_pqc": float(np.median(r[neg_mask])) if n0 > 0 else None,
    }


def kitagawa_decomp(
    prov_high: np.ndarray,
    y_high: np.ndarray,
    prov_low: np.ndarray,
    y_low: np.ndarray,
) -> dict[str, float | int]:
    """Kitagawa two-factor decomposition of rate gap (R_high - R_low).

    Splits total_gap into:
      composition_effect = sum_p (s_hi,p - s_lo,p) * (r_hi,p + r_lo,p) / 2
      rate_effect        = sum_p (s_hi,p + s_lo,p) / 2 * (r_hi,p - r_lo,p)
    """
    n_hi = len(y_high)
    n_lo = len(y_low)
    r_hi_tot = float(np.mean(y_high))
    r_lo_tot = float(np.mean(y_low))
    gap = r_hi_tot - r_lo_tot

    all_p = sorted(set(prov_high.tolist()) | set(prov_low.tolist()))
    comp = 0.0
    rate = 0.0
    for p in all_p:
        m_hi = prov_high == p
        m_lo = prov_low == p
        c_hi = int(np.sum(m_hi))
        c_lo = int(np.sum(m_lo))
        s_hi = c_hi / n_hi
        s_lo = c_lo / n_lo
        r_hi = float(np.mean(y_high[m_hi])) if c_hi > 0 else 0.0
        r_lo = float(np.mean(y_low[m_lo])) if c_lo > 0 else 0.0
        comp += (s_hi - s_lo) * (r_hi + r_lo) / 2.0
        rate += ((s_hi + s_lo) / 2.0) * (r_hi - r_lo)

    return {
        "high_n": int(n_hi),
        "low_n": int(n_lo),
        "high_rate": r_hi_tot,
        "low_rate": r_lo_tot,
        "total_gap": float(gap),
        "composition_effect": float(comp),
        "rate_effect": float(rate),
        "composition_share": float(comp / gap) if gap != 0.0 else 0.0,
        "rate_share": float(rate / gap) if gap != 0.0 else 0.0,
    }


def mcnemar_paired(n00: int, n01: int, n10: int, n11: int) -> dict[str, float | int]:
    """Paired McNemar test (continuity-corrected chi-squared + exact two-sided binomial)."""
    b = int(n01)  # control=0, alt=1 (e.g., apex=0 & www=1, or tcp=0 & quic=1)
    c = int(n10)  # control=1, alt=0 (e.g., apex=1 & www=0, or tcp=1 & quic=0)
    disc = b + c
    tot = int(n00) + b + c + int(n11)
    if disc > 0:
        chi2_cc = (abs(b - c) - 1.0) ** 2 / disc if abs(b - c) >= 1 else 0.0
        p_cc = float(sp_stats.chi2.sf(chi2_cc, df=1))
        exact_p = float(sp_stats.binomtest(min(b, c), disc, 0.5, alternative="two-sided").pvalue)
    else:
        chi2_cc = 0.0
        p_cc = 1.0
        exact_p = 1.0
    return {
        "n00": int(n00),
        "n01": b,
        "n10": c,
        "n11": int(n11),
        "total": tot,
        "discordant": disc,
        "chi2_cc": float(chi2_cc),
        "p_cc": p_cc,
        "exact_p": exact_p,
    }


def fit_clustered_logit(
    X: np.ndarray,
    y: np.ndarray,
    cluster_ids: np.ndarray,
    term_names: list[str],
    max_iter: int = 50,
    tol: float = 1e-10,
) -> dict[str, object]:
    """Fit binary logistic regression via IRLS and compute Liang-Zeger clustered SEs.

    Parameters
    ----------
    X : float64 matrix (N, P) including intercept column
    y : float64 or int8 vector (N,) in {0, 1}
    cluster_ids : integer cluster index vector (N,) in 0..G-1
    term_names : list of length P
    """
    X = np.asarray(X, dtype=np.float64)
    y = np.asarray(y, dtype=np.float64)
    n, p = X.shape
    beta = np.zeros(p, dtype=np.float64)
    # Initialize intercept at marginal log-odds for fast convergence
    p_bar = float(np.clip(np.mean(y), 1e-6, 1.0 - 1e-6))
    beta[0] = math.log(p_bar / (1.0 - p_bar))

    def loglik(b: np.ndarray) -> float:
        eta = np.clip(X @ b, -30.0, 30.0)
        return float(np.sum(y * eta - np.logaddexp(0.0, eta)))

    ll = loglik(beta)
    converged = False
    iters = 0
    for it in range(1, max_iter + 1):
        iters = it
        eta = np.clip(X @ beta, -30.0, 30.0)
        mu = 1.0 / (1.0 + np.exp(-eta))
        w = np.clip(mu * (1.0 - mu), 1e-12, None)
        grad = X.T @ (y - mu)
        Xw = X * np.sqrt(w)[:, None]
        hess = Xw.T @ Xw
        # Tiny ridge guard only if near-singular from complete separation
        hess.flat[:: p + 1] += 1e-12
        try:
            step = np.linalg.solve(hess, grad)
        except np.linalg.LinAlgError:
            step = np.linalg.lstsq(hess, grad, rcond=None)[0]

        # Step-halving line search to guarantee non-decreasing log-likelihood
        alpha = 1.0
        ll_new = ll
        beta_new = beta
        for _ in range(15):
            cand = beta + alpha * step
            ll_cand = loglik(cand)
            if ll_cand >= ll - 1e-9:
                beta_new = cand
                ll_new = ll_cand
                break
            alpha *= 0.5

        max_diff = float(np.max(np.abs(beta_new - beta)))
        rel_ll = abs(ll_new - ll) / (0.1 + abs(ll_new))
        beta = beta_new
        ll = ll_new
        if max_diff < tol or rel_ll < 1e-10:
            converged = True
            break

    # Final fitted probabilities and Fisher information inverse (bread)
    eta = np.clip(X @ beta, -30.0, 30.0)
    mu = 1.0 / (1.0 + np.exp(-eta))
    w = np.clip(mu * (1.0 - mu), 1e-12, None)
    Xw = X * np.sqrt(w)[:, None]
    hess = Xw.T @ Xw
    hess.flat[:: p + 1] += 1e-12
    bread = np.linalg.inv(hess)

    # Cluster-summed score vectors u_g = sum_{i in g} (y_i - mu_i) * x_i
    resid = y - mu
    _, inv_idx = np.unique(cluster_ids, return_inverse=True)
    n_clusters = int(np.max(inv_idx)) + 1
    U = np.zeros((n_clusters, p), dtype=np.float64)
    for j in range(p):
        U[:, j] = np.bincount(inv_idx, weights=X[:, j] * resid, minlength=n_clusters)

    meat = U.T @ U
    scale = (n_clusters / (n_clusters - 1.0)) if n_clusters > 1 else 1.0
    v_cluster = scale * (bread @ meat @ bread)

    naive_se = np.sqrt(np.maximum(np.diag(bread), 0.0))
    clust_se = np.sqrt(np.maximum(np.diag(v_cluster), 0.0))
    z_crit = float(sp_stats.norm.ppf(0.975))

    terms = []
    for j, name in enumerate(term_names):
        b = float(beta[j])
        nse = float(naive_se[j])
        cse = float(clust_se[j])
        nz = b / nse if nse > 0.0 else 0.0
        np_val = float(2.0 * sp_stats.norm.sf(abs(nz)))
        cz = b / cse if cse > 0.0 else 0.0
        cp_val = float(2.0 * sp_stats.norm.sf(abs(cz)))
        terms.append({
            "name": name,
            "beta": b,
            "odds_ratio": float(math.exp(min(b, 700.0))),
            "naive_se": nse,
            "naive_z": float(nz),
            "naive_p": np_val,
            "cluster_se": cse,
            "se_inflation": float(cse / nse) if nse > 0.0 else None,
            "cluster_z": float(cz),
            "cluster_p": cp_val,
            "cluster_or_low": float(math.exp(max(-700.0, b - z_crit * cse))),
            "cluster_or_high": float(math.exp(min(700.0, b + z_crit * cse))),
            "naive_or_low": float(math.exp(max(-700.0, b - z_crit * nse))),
            "naive_or_high": float(math.exp(min(700.0, b + z_crit * nse))),
        })

    return {
        "denom": int(n),
        "events": int(np.sum(y == 1.0)),
        "clusters": int(n_clusters),
        "iterations": int(iters),
        "converged": bool(converged),
        "log_likelihood": float(ll),
        "terms": terms,
    }


def hhi_and_top_k(counts: list[int], total: int, ks: tuple[int, ...] = (5, 10)) -> dict[str, float]:
    """Compute Herfindahl-Hirschman Index, effective operator count, and top-k shares."""
    if total <= 0 or not counts:
        return {"hhi": 0.0, "effective_n": 0.0, **{f"top{k}_share": 0.0 for k in ks}}
    arr = np.sort(np.asarray(counts, dtype=np.float64))[::-1]
    shares = arr / float(total)
    hhi = float(np.sum(shares ** 2))
    res: dict[str, float] = {
        "hhi": hhi,
        "effective_n": float(1.0 / hhi) if hhi > 0.0 else 0.0,
    }
    for k in ks:
        res[f"top{k}_share"] = float(np.sum(shares[:k]))
    return res
