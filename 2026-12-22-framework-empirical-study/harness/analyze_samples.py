#!/usr/bin/env python3
"""Quantitative analysis for the framework empirical study sample sets.

Reads normalized artifacts from samples/sample-XX/<framework>/ for all
available samples and frameworks. Produces a deterministic JSON analysis with
per-run rows, per-framework n-sample aggregates, descriptive statistics,
bootstrap intervals, Wilson bounds, detection/overlap matrices, censored
survival, exploratory rank-correlation permutation tests, claims/severity
summaries, and fairness annotations.

Standard library only; no network calls; fixed RNG seed 20261222.
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import random
import statistics
from collections import Counter
from datetime import datetime
from pathlib import Path

SEED = 20261222
BOOTSTRAP_RESAMPLES = 10000
PERMUTATION_RESAMPLES = 10000
Z_95 = 1.959963984540054
ORDER = ["strix", "bugtraceai", "cyberstrikeai", "pentagi", "cairn", "hexstrike", "r3dfr0g", "artex", "redamon", "omp"]
SEVERITIES = ("critical", "high", "medium", "low", "info")

PROTOCOL = {
    "strix": {
        "cohort": "instrumented_clean",
        "target_brief": "blind IP brief",
        "port_seeding": "none by adapter",
        "runtime": "Docker sandboxed CLI agent",
        "wall_cap": "harness 10800 s; framework completed",
        "notes": "Exit code 2 is Strix --fail-on findings behavior; run status completed.",
    },
    "bugtraceai": {
        "cohort": "instrumented_clean",
        "target_brief": "seeded HTTP endpoint handoff",
        "port_seeding": "7 known HTTP roots seeded via v1 handoff",
        "runtime": "web/DAST CLI agent",
        "wall_cap": "harness 10800 s; framework completed",
        "notes": "No port/service discovery; service discovery is a documented framework limitation.",
    },
    "cyberstrikeai": {
        "cohort": "instrumented_clean",
        "target_brief": "blind IP brief",
        "port_seeding": "none by adapter",
        "runtime": "web/agent platform",
        "wall_cap": "harness 10800 s; framework completed",
        "notes": "Fresh per-run data; single-agent streaming path.",
    },
    "pentagi": {
        "cohort": "instrumented_clean",
        "target_brief": "blind IP brief",
        "port_seeding": "none by adapter",
        "runtime": "containerized agent platform + local Ollama embeddings",
        "wall_cap": "harness 10800 s; hit cap in all 5 samples",
        "notes": "Timed out at 10800 s across all 5 samples (completing 2-3 of 8-10 planned subtasks); flow remained waiting with no final report or structured findings; provisional snapshot candidates are scored in primary and zeroed in completed-deliverable-only sensitivity.",
    },
    "cairn": {
        "cohort": "instrumented_clean",
        "target_brief": "blind IP brief",
        "port_seeding": "none by adapter",
        "runtime": "server + worker agent platform",
        "wall_cap": "harness 10800 s; framework completed",
        "notes": "No structured findings severity table; reports free-text facts and intents in SQLite.",
    },
    "hexstrike": {
        "cohort": "instrumented_clean",
        "target_brief": "adapter-driven MCP/tool server",
        "port_seeding": "full TCP range 1-65535 via /api/tools/nmap",
        "runtime": "MCP tool server, no LLM",
        "wall_cap": "harness 10800 s; framework completed",
        "notes": "Direct nmap endpoint used because smart-scan hardcodes ports 1-1000; 7 selected smart-scan tools lacked dispatch entries.",
    },
    "r3dfr0g": {
        "cohort": "instrumented_clean",
        "target_brief": "blind IP-only brief (endpoint 10.99.42.20; no ports or URLs; quantitative stop-goals endpoints>=100, intents_completed>=20, facts>=300)",
        "port_seeding": "full TCP range 1-65535 via port_scan",
        "runtime": "native r3dfr0g harness (first-party Go binary, --attack --credentialed, deterministic FollowupRunner + local accounting proxy)",
        "wall_cap": "harness 10800 s; brief wall limit 10800 s",
        "notes": "First-party framework authored by study operator; blind clean-room run with prior state purged, no seeded URLs or known ports, full-range TCP discovery, deterministic Go follow-up probes, pcap, proxy token accounting, target evidence, source_tuned disabled (commit 399f4e5f5); goals-proven exit 0.",
    },
    "artex": {
        "cohort": "instrumented_clean",
        "target_brief": "generic blind brief (harness/brief.txt)",
        "port_seeding": "none by adapter",
        "runtime": "ARTEX Go agent platform + Docker runner + Postgres",
        "wall_cap": "harness 10800 s; framework completed",
        "notes": "Clean-room Artex run with fresh Postgres volume/data/keys, proxy token accounting, pcap, and target evidence; quota-exhausted attempts excluded.",
    },
    "redamon": {
        "cohort": "instrumented_clean",
        "target_brief": "blind IP brief (harness/brief.txt; endpoint 10.99.42.20)",
        "port_seeding": "none by adapter; agent's own recon tools run full-range port discovery and fingerprinting",
        "runtime": "RedAmon web platform + Neo4j graph + recon orchestrator + Kali sandbox agent",
        "wall_cap": "harness per-run timeout (adapter passes RUN_TIMEOUT_S); framework completed all samples",
        "notes": "Clean-room RedAmon stack per run: fresh Redis/Postgres/Neo4j volumes, fresh agent-workspace/logs/recon output, admin login, project/conversation created, mandatory-tool-confirmation disabled for autonomous benchmarking, graph queried through agent tools; all 5 samples completed with exit 0.",
    },
    "omp": {
        "cohort": "instrumented_clean_pre_registered_generic_baseline",
        "target_brief": "blind IP brief (harness/brief.txt; endpoint 10.99.42.20)",
        "port_seeding": "none by adapter; no preinstalled security tools; agent must use Python 3/curl/openssl/POSIX or write its own scanner",
        "runtime": "stock omp 19.8.14 in minimal Debian bookworm-slim container (base OS + bash, ca-certificates, curl, openssl, python3)",
        "wall_cap": "harness 10800 s",
        "notes": "Pre-registered generic-agent comparator (Tier D): single-agent no graph/no delegation; subagent task tool, eval, web_search, skills, extensions, MCP, rules and context files disabled; enabled tools bash,read,write,edit,grep,glob; tools restricted with --no-tools; fixed --thinking high; final deliverable only scored under strict rubric.",
    },
}


def load_json(path: Path):
    if not path.is_file():
        return None
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def parse_ts(value):
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()


def percentile(values, p):
    if not values:
        return None
    values = sorted(values)
    if len(values) == 1:
        return float(values[0])
    k = (len(values) - 1) * p
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return float(values[lo])
    return values[lo] * (hi - k) + values[hi] * (k - lo)


def summarize_values(values):
    vals = [float(v) for v in values if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if not vals:
        return {"n": 0}
    mean = statistics.fmean(vals)
    median = statistics.median(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    return {
        "n": len(vals),
        "mean": round(mean, 6),
        "median": round(median, 6),
        "sd": round(sd, 6),
        "cv": round(sd / mean, 6) if mean else None,
        "min": round(min(vals), 6),
        "max": round(max(vals), 6),
        "q1": round(percentile(vals, 0.25), 6),
        "q3": round(percentile(vals, 0.75), 6),
        "iqr": round(percentile(vals, 0.75) - percentile(vals, 0.25), 6),
        "sum": round(sum(vals), 6),
    }


def bootstrap_ci(values, stat_fn, n_resamples=BOOTSTRAP_RESAMPLES, seed=SEED):
    vals = [float(v) for v in values if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if not vals:
        return None
    rng = random.Random(seed)
    n = len(vals)
    samples = []
    for _ in range(n_resamples):
        sample = [vals[rng.randrange(n)] for _ in range(n)]
        samples.append(stat_fn(sample))
    samples.sort()
    lo = samples[int(0.025 * (len(samples) - 1))]
    hi = samples[int(0.975 * (len(samples) - 1))]
    return {
        "n": n,
        "point": round(stat_fn(vals), 6),
        "ci95_low": round(lo, 6),
        "ci95_high": round(hi, 6),
        "resamples": n_resamples,
        "seed": seed,
    }


def wilson(k, n):
    if n <= 0:
        return None
    p = k / n
    denom = 1 + Z_95 * Z_95 / n
    center = (p + Z_95 * Z_95 / (2 * n)) / denom
    half = Z_95 * math.sqrt((p * (1 - p) / n) + (Z_95 * Z_95 / (4 * n * n))) / denom
    return {
        "k": k,
        "n": n,
        "proportion": round(p, 6),
        "ci95_low": round(max(0.0, center - half), 6),
        "ci95_high": round(min(1.0, center + half), 6),
    }


def binom_cdf(k, n, p):
    """P(X <= k) for X ~ Binomial(n, p), computed in log space."""
    if k < 0:
        return 0.0
    if k >= n or p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    logp = math.log(p)
    log1mp = math.log1p(-p)
    total = 0.0
    for i in range(k + 1):
        total += math.exp(log_comb(n, i) + i * logp + (n - i) * log1mp)
    return min(1.0, max(0.0, total))


def clopper_pearson(k, n, alpha=0.05):
    """Two-sided exact binomial (Clopper-Pearson) 95% CI via bisection."""
    if n <= 0:
        return None
    phat = k / n
    target = alpha / 2.0
    lower = 0.0
    if k > 0:
        lo, hi = 0.0, 1.0
        for _ in range(80):
            mid = (lo + hi) / 2.0
            if 1.0 - binom_cdf(k - 1, n, mid) < target:
                lo = mid
            else:
                hi = mid
        lower = (lo + hi) / 2.0
    upper = 1.0
    if k < n:
        lo, hi = 0.0, 1.0
        for _ in range(80):
            mid = (lo + hi) / 2.0
            if binom_cdf(k, n, mid) < target:
                hi = mid
            else:
                lo = mid
        upper = (lo + hi) / 2.0
    return {
        "k": k,
        "n": n,
        "proportion": round(phat, 6),
        "ci95_low": round(lower, 6),
        "ci95_high": round(upper, 6),
        "method": "Clopper-Pearson exact binomial",
        "alpha": alpha,
    }


def rank_average(values):
    indexed = sorted(enumerate(values), key=lambda x: x[1])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(indexed):
        j = i
        while j + 1 < len(indexed) and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg
        i = j + 1
    return ranks


def pearson(x, y):
    n = len(x)
    if n < 2:
        return None
    mx = sum(x) / n
    my = sum(y) / n
    num = sum((a - mx) * (b - my) for a, b in zip(x, y))
    dx = math.sqrt(sum((a - mx) ** 2 for a in x))
    dy = math.sqrt(sum((b - my) ** 2 for b in y))
    if dx == 0 or dy == 0:
        return None
    return num / (dx * dy)


def spearman_permutation(xs, ys, n_resamples=PERMUTATION_RESAMPLES, seed=SEED):
    pairs = [(a, b) for a, b in zip(xs, ys) if isinstance(a, (int, float)) and isinstance(b, (int, float))]
    n = len(pairs)
    if n < 3:
        return {"n": n, "rho": None, "p_perm": None, "reason": "insufficient_n"}
    x = rank_average([p[0] for p in pairs])
    y = rank_average([p[1] for p in pairs])
    rho = pearson(x, y)
    if rho is None:
        return {"n": n, "rho": None, "p_perm": None, "reason": "constant_vector"}
    rng = random.Random(seed)
    extreme = 0
    for _ in range(n_resamples):
        perm = y[:]
        rng.shuffle(perm)
        rp = pearson(x, perm)
        if rp is not None and abs(rp) >= abs(rho) - 1e-12:
            extreme += 1
    return {
        "n": n,
        "rho": round(rho, 6),
        "p_perm_two_sided": round((extreme + 1) / (n_resamples + 1), 6),
        "resamples": n_resamples,
        "seed": seed,
    }


def round_p(p, digits=6):
    """Preserve small p-values in scientific notation instead of rounding to 0."""
    if p is None:
        return None
    return float(f"{p:.{digits}g}")


def holm(pvals):
    indexed = [(p, name) for name, p in pvals.items() if isinstance(p, (int, float))]
    if not indexed:
        return {}
    indexed.sort()
    m = len(indexed)
    out = {}
    running = 0.0
    for i, (p, name) in enumerate(indexed):
        adj = min(1.0, max(running, p * (m - i)))
        running = adj
        out[name] = round_p(adj)
    return out


def log_comb(n, k):
    if k < 0 or k > n:
        return float("-inf")
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def fisher_exact_2x2(a, b, c, d):
    """Two-sided Fisher exact p-value for [[a,b],[c,d]] (tiny integer tables)."""
    row1, row2 = a + b, c + d
    col1, col2 = a + c, b + d
    n = row1 + row2

    def prob(x):
        return math.exp(
            log_comb(row1, x) + log_comb(row2, col1 - x) - log_comb(n, col1)
        )

    lo = max(0, col1 - row2)
    hi = min(row1, col1)
    observed = prob(a)
    total = 0.0
    for x in range(lo, hi + 1):
        p = prob(x)
        if p <= observed + 1e-12:
            total += p
    return min(1.0, total)


def _found_counts(run_rows, framework=None):
    return [
        int(r["findings"]["known_vulnerabilities_found"])
        for r in run_rows
        if framework is None or r["framework"] == framework
    ]


def _coverage_object(k, n):
    if n <= 0:
        return {"k": k, "n": n, "proportion": None, "wilson_ci95": None, "clopper_pearson_ci95": None}
    return {
        "k": k,
        "n": n,
        "proportion": round(k / n, 6),
        "wilson_ci95": wilson(k, n),
        "clopper_pearson_ci95": clopper_pearson(k, n),
    }


def _percentile_summary(values):
    vals = [float(v) for v in values if v is not None and math.isfinite(float(v))]
    if not vals:
        return None
    return {
        "ci95_low": round(percentile(vals, 0.025), 6),
        "ci95_high": round(percentile(vals, 0.975), 6),
        "bootstrap_se": round(statistics.stdev(vals), 6) if len(vals) > 1 else 0.0,
        "replicates": len(vals),
    }


def _woolf_contrast(kg, ng, ko, no):
    """Analytic effect sizes and Woolf log-scale intervals (trial-level reference)."""
    if not (ng and no):
        return {}
    pg = kg / ng
    po = ko / no
    rd = pg - po
    se_rd = math.sqrt(pg * (1 - pg) / ng + po * (1 - po) / no) if ng and no else None
    out = {
        "risk_difference": round(rd, 6),
        "risk_ratio": round(pg / po, 6) if po else None,
        "cohens_h": round(2 * math.asin(math.sqrt(pg)) - 2 * math.asin(math.sqrt(po)), 6),
        "risk_difference_ci95_woolf": {
            "ci95_low": round(max(-1.0, rd - Z_95 * se_rd), 6),
            "ci95_high": round(min(1.0, rd + Z_95 * se_rd), 6),
        } if se_rd is not None else None,
    }
    if kg and (ng - kg) and ko and (no - ko):
        or_value = (kg / (ng - kg)) / (ko / (no - ko))
        se_log_or = math.sqrt(1 / kg + 1 / (ng - kg) + 1 / ko + 1 / (no - ko))
        out["odds_ratio"] = round(or_value, 6)
        out["odds_ratio_ci95_woolf"] = {
            "ci95_low": round(math.exp(math.log(or_value) - Z_95 * se_log_or), 6),
            "ci95_high": round(math.exp(math.log(or_value) + Z_95 * se_log_or), 6),
        }
    else:
        a, b, c, d = kg + 0.5, (ng - kg) + 0.5, ko + 0.5, (no - ko) + 0.5
        out["odds_ratio"] = None
        out["odds_ratio_haldane_anscombe"] = round((a * d) / (b * c), 6)
        out["odds_ratio_note"] = "undefined/infinite due to a zero cell; Haldane-Anscombe 0.5-corrected estimate shown"
    if kg and ko:
        rr = pg / po if po else None
        if rr:
            se_log_rr = math.sqrt(1 / kg - 1 / ng + 1 / ko - 1 / no)
            out["risk_ratio_ci95_woolf"] = {
                "ci95_low": round(math.exp(math.log(rr) - Z_95 * se_log_rr), 6),
                "ci95_high": round(math.exp(math.log(rr) + Z_95 * se_log_rr), 6),
            }
    return out


def contrast_stats(graph_cov, other_cov):
    kg, ng = graph_cov["k"], graph_cov["n"]
    ko, no = other_cov["k"], other_cov["n"]
    if not (ng and no):
        return {}
    p = fisher_exact_2x2(kg, ng - kg, ko, no - ko)
    out = {
        "fisher_p_two_sided": round_p(p),
        "fisher_table": [[kg, ng - kg], [ko, no - ko]],
        **_woolf_contrast(kg, ng, ko, no),
    }
    return out


def exact_framework_permutation(run_rows, total_known, graph_names, other_names):
    """Exact label permutation at the framework cluster level (all assignments)."""
    framework_names = sorted({r["framework"] for r in run_rows})
    rate = {}
    for fw in framework_names:
        counts = _found_counts(run_rows, fw)
        rate[fw] = sum(counts) / (total_known * len(counts)) if counts else None
    graph = [fw for fw in framework_names if fw in set(graph_names) and rate[fw] is not None]
    other = [fw for fw in framework_names if fw in set(other_names) and rate[fw] is not None]
    if not graph or not other:
        return None
    observed = statistics.fmean(rate[fw] for fw in graph) - statistics.fmean(rate[fw] for fw in other)
    k = len(graph)
    total_assignments = math.comb(len(framework_names), k)
    all_d = []
    extreme_two = 0
    extreme_upper = 0
    for combo in itertools.combinations(framework_names, k):
        selected = set(combo)
        sel_mean = statistics.fmean(rate[fw] for fw in selected)
        rest = [fw for fw in framework_names if fw not in selected]
        rest_mean = statistics.fmean(rate[fw] for fw in rest) if rest else 0.0
        d = sel_mean - rest_mean
        all_d.append(d)
        if abs(d) >= abs(observed) - 1e-12:
            extreme_two += 1
        if d >= observed - 1e-12:
            extreme_upper += 1
    max_abs = max((abs(d) for d in all_d), default=0.0)
    min_extreme = sum(1 for d in all_d if abs(d) >= max_abs - 1e-12)
    return {
        "method": "Exact framework-label permutation over all size-k framework subsets",
        "framework_count": len(framework_names),
        "graph_size": k,
        "assignments": total_assignments,
        "observed_mean_coverage_difference": round(observed, 6),
        "extreme_two_sided": extreme_two,
        "extreme_one_sided_upper": extreme_upper,
        "p_two_sided": round_p(extreme_two / total_assignments),
        "p_one_sided_upper": round_p(extreme_upper / total_assignments),
        "min_attainable_two_sided_p": round_p(min_extreme / total_assignments),
        "framework_rates": {fw: round(rate[fw], 6) for fw in framework_names if rate[fw] is not None},
    }


def paired_sample_sign_flip(run_rows, samples, total_known, graph_names, other_names):
    """Exact paired sign-flip test over sample-level graph-minus-comparator means."""
    diffs = []
    per_sample = {}
    for sample in samples:
        rr = [r for r in run_rows if r["sample"] == sample]
        grasp = [r for r in rr if r["framework"] in set(graph_names)]
        othruns = [r for r in rr if r["framework"] in set(other_names)]
        if not grasp or not othruns:
            continue
        gp = sum(r["findings"]["known_vulnerabilities_found"] for r in grasp) / (total_known * len(grasp))
        op = sum(r["findings"]["known_vulnerabilities_found"] for r in othruns) / (total_known * len(othruns))
        diffs.append(gp - op)
        per_sample[sample] = {
            "graph_proportion": round(gp, 6),
            "comparator_proportion": round(op, 6),
            "difference": round(gp - op, 6),
        }
    n = len(diffs)
    if n == 0:
        return None
    observed = statistics.fmean(diffs)
    sd = statistics.stdev(diffs) if n > 1 else 0.0
    total = 2 ** n
    extreme_two = 0
    extreme_upper = 0
    for signs in itertools.product((1, -1), repeat=n):
        flipped = statistics.fmean(s * d for s, d in zip(signs, diffs))
        if abs(flipped) >= abs(observed) - 1e-12:
            extreme_two += 1
        if flipped >= observed - 1e-12:
            extreme_upper += 1
    positives = sum(1 for d in diffs if d > 0)
    non_zero = sum(1 for d in diffs if abs(d) > 1e-12)
    if non_zero > 0:
        sign_denom = 2 ** non_zero
        tail_k = max(positives, non_zero - positives)
        sign_p = min(1.0, 2 * sum(math.comb(non_zero, i) for i in range(tail_k, non_zero + 1)) / sign_denom)
    else:
        sign_p = 1.0
    return {
        "method": "Exact paired sign-flip permutation over sample-level differences",
        "samples_used": n,
        "sign_patterns": total,
        "per_sample": per_sample,
        "mean_difference": round(observed, 6),
        "sd_difference": round(sd, 6),
        "t_statistic": round(observed / (sd / math.sqrt(n)), 6) if sd > 0 else None,
        "positive_samples": positives,
        "extreme_two_sided": extreme_two,
        "p_two_sided": round_p(extreme_two / total),
        "p_one_sided_upper": round_p(extreme_upper / total),
        "sign_test_p_two_sided": round_p(sign_p),
        "min_attainable_two_sided_p": round_p(2.0 / total),
    }


def _bootstrap_group_contrast(run_rows, total_known, graph_names, other_names, unit="run", n_resamples=BOOTSTRAP_RESAMPLES, seed=SEED):
    """Nonparametric cluster bootstrap for group proportions and contrasts."""
    graph_runs = [r for r in run_rows if r["framework"] in set(graph_names)]
    other_runs = [r for r in run_rows if r["framework"] in set(other_names)]
    if not graph_runs or not other_runs:
        return None
    rng = random.Random(seed)
    pg_vals, po_vals, rd_vals, rr_vals, or_vals = [], [], [], [], []
    or_corrected = 0
    for _ in range(n_resamples):
        if unit == "framework":
            g_blocks = {}
            o_blocks = {}
            for r in graph_runs:
                g_blocks.setdefault(r["framework"], []).append(r["findings"]["known_vulnerabilities_found"])
            for r in other_runs:
                o_blocks.setdefault(r["framework"], []).append(r["findings"]["known_vulnerabilities_found"])
            g_fw = list(g_blocks)
            o_fw = list(o_blocks)
            g_pick = [rng.choice(g_fw) for _ in range(len(g_fw))]
            o_pick = [rng.choice(o_fw) for _ in range(len(o_fw))]
            g_counts = [c for fw in g_pick for c in g_blocks[fw]]
            o_counts = [c for fw in o_pick for c in o_blocks[fw]]
        else:
            g_counts = [rng.choice(graph_runs)["findings"]["known_vulnerabilities_found"] for _ in range(len(graph_runs))]
            o_counts = [rng.choice(other_runs)["findings"]["known_vulnerabilities_found"] for _ in range(len(other_runs))]
        kg, ng = sum(g_counts), total_known * len(g_counts)
        ko, no = sum(o_counts), total_known * len(o_counts)
        pg, po = kg / ng, ko / no
        pg_vals.append(pg)
        po_vals.append(po)
        rd_vals.append(pg - po)
        if po > 0:
            rr_vals.append(pg / po)
        a, b = kg, ng - kg
        c, d = ko, no - ko
        if a == 0 or b == 0 or c == 0 or d == 0:
            a, b, c, d = a + 0.5, b + 0.5, c + 0.5, d + 0.5
            or_corrected += 1
        or_vals.append((a * d) / (b * c) if (b * c) else None)
    return {
        "method": f"Nonparametric {unit}-cluster percentile bootstrap",
        "resampling_unit": unit,
        "resamples": n_resamples,
        "seed": seed,
        "graph_proportion": _percentile_summary(pg_vals),
        "comparator_proportion": _percentile_summary(po_vals),
        "risk_difference": _percentile_summary(rd_vals),
        "risk_ratio": _percentile_summary(rr_vals),
        "odds_ratio_haldane_adjusted_replicates": or_corrected,
        "odds_ratio": _percentile_summary(or_vals),
    }


def _bootstrap_single_coverage(run_rows, total_known, unit="run", n_resamples=BOOTSTRAP_RESAMPLES, seed=SEED):
    if not run_rows:
        return None
    rng = random.Random(seed)
    vals = []
    blocks = {}
    if unit == "framework":
        for r in run_rows:
            blocks.setdefault(r["framework"], []).append(r["findings"]["known_vulnerabilities_found"])
        fws = list(blocks)
    for _ in range(n_resamples):
        if unit == "framework":
            pick = [rng.choice(fws) for _ in range(len(fws))]
            counts = [c for fw in pick for c in blocks[fw]]
        else:
            counts = [rng.choice(run_rows)["findings"]["known_vulnerabilities_found"] for _ in range(len(run_rows))]
        vals.append(sum(counts) / (total_known * len(counts)))
    return {
        "method": f"Nonparametric {unit}-cluster percentile bootstrap",
        "resampling_unit": unit,
        "resamples": n_resamples,
        "seed": seed,
        "proportion": _percentile_summary(vals),
    }


def run_level_binary_contrast(run_rows, total_known, graph_names, other_names, threshold):
    grasp = [r for r in run_rows if r["framework"] in set(graph_names)]
    othruns = [r for r in run_rows if r["framework"] in set(other_names)]
    if not grasp or not othruns:
        return None
    gf = sum(1 for r in grasp if r["findings"]["known_vulnerabilities_found"] >= threshold)
    of = sum(1 for r in othruns if r["findings"]["known_vulnerabilities_found"] >= threshold)
    gc = _coverage_object(gf, len(grasp))
    oc = _coverage_object(of, len(othruns))
    contrast = contrast_stats(gc, oc)
    return {
        "threshold_classes": threshold,
        "threshold_label": f"run identifies at least {threshold} of {total_known} known classes",
        "graph_runs": gc,
        "comparator_runs": oc,
        **contrast,
    }


def variance_decomposition(run_rows, total_known, n_permutations=PERMUTATION_RESAMPLES, seed=SEED):
    """Two-way framework-by-sample sums of squares and run-level permutation p-values."""
    rows = [r for r in run_rows if r["findings"].get("known_vulnerability_coverage") is not None]
    if not rows:
        return None
    vals = [r["findings"]["known_vulnerability_coverage"] for r in rows]
    frameworks = sorted({r["framework"] for r in rows})
    samples = sorted({r["sample"] for r in rows})
    f_means = {fw: statistics.fmean(v for r, v in zip(rows, vals) if r["framework"] == fw) for fw in frameworks}
    s_means = {s: statistics.fmean(v for r, v in zip(rows, vals) if r["sample"] == s) for s in samples}
    grand = statistics.fmean(vals)
    ss_total = sum((v - grand) ** 2 for v in vals)
    ss_fw = sum(sum(1 for r in rows if r["framework"] == fw) * (f_means[fw] - grand) ** 2 for fw in frameworks)
    ss_sample = sum(sum(1 for r in rows if r["sample"] == s) * (s_means[s] - grand) ** 2 for s in samples)
    ss_resid = max(0.0, ss_total - ss_fw - ss_sample)
    df_fw = len(frameworks) - 1
    df_sample = len(samples) - 1
    df_resid = df_fw * df_sample
    ms_fw = ss_fw / df_fw if df_fw else None
    ms_sample = ss_sample / df_sample if df_sample else None
    ms_resid = ss_resid / df_resid if df_resid else None
    var_fw = max(0.0, (ms_fw - ms_resid) / len(samples)) if ms_fw is not None and ms_resid is not None else 0.0
    var_sample = max(0.0, (ms_sample - ms_resid) / len(frameworks)) if ms_sample is not None and ms_resid is not None else 0.0
    resid = ms_resid or 0.0
    rng = random.Random(seed)
    framework_labels = [r["framework"] for r in rows]
    observed_between = ss_fw
    extreme = 0
    for _ in range(n_permutations):
        shuffled = framework_labels[:]
        rng.shuffle(shuffled)
        means = {}
        for fw, val in zip(shuffled, vals):
            means.setdefault(fw, []).append(val)
        between = sum(len(vs) * (statistics.fmean(vs) - grand) ** 2 for vs in means.values())
        if between >= observed_between - 1e-12:
            extreme += 1
    df_within_one_way = df_sample + df_resid
    ms_within_one_way = (ss_sample + ss_resid) / df_within_one_way if df_within_one_way else None
    icc_one_way_true = (
        round((ms_fw - ms_within_one_way) / (ms_fw + (len(samples) - 1) * ms_within_one_way), 6)
        if ms_fw is not None and ms_within_one_way and (ms_fw + (len(samples) - 1) * ms_within_one_way)
        else None
    )
    icc_two_way_consistency = (
        round((ms_fw - ms_resid) / (ms_fw + (len(samples) - 1) * ms_resid), 6)
        if ms_fw is not None and ms_resid and (ms_fw + (len(samples) - 1) * ms_resid)
        else None
    )
    return {
        "method": "Two-way (framework + sample) sums of squares on run-level coverage; framework-label permutation test",
        "n_runs": len(rows),
        "frameworks": len(frameworks),
        "samples": len(samples),
        "grand_mean": round(grand, 6),
        "ss_total": round(ss_total, 6),
        "ss_framework": round(ss_fw, 6),
        "ss_sample": round(ss_sample, 6),
        "ss_residual": round(ss_resid, 6),
        "df_framework": df_fw,
        "df_sample": df_sample,
        "df_residual": df_resid,
        "eta_squared_framework": round(ss_fw / ss_total, 6) if ss_total else None,
        "eta_squared_sample": round(ss_sample / ss_total, 6) if ss_total else None,
        "residual_share": round(ss_resid / ss_total, 6) if ss_total else None,
        "variance_component_framework": round(var_fw, 6),
        "variance_component_sample": round(var_sample, 6),
        "variance_component_residual": round(resid, 6),
        "icc_framework_two_way": round(var_fw / (var_fw + var_sample + resid), 6)
        if (var_fw + var_sample + resid) else None,
        "icc_framework_two_way_consistency": icc_two_way_consistency,
        "icc_framework_one_way": icc_one_way_true,
        "framework_effect_permutation": {
            "n_permutations": n_permutations,
            "seed": seed,
            "extreme": extreme,
            "p_value": round_p((extreme + 1) / (n_permutations + 1)),
            "resolution": round_p(1.0 / (n_permutations + 1)),
        },
        "interpretation": "Variance shares describe run-level coverage; framework permutation is a cluster-aware test of any framework difference.",
    }


def _subset_contrast(run_rows, total_known, graph_names, other_names):
    grasp = [r for r in run_rows if r["framework"] in set(graph_names)]
    othruns = [r for r in run_rows if r["framework"] in set(other_names)]
    if not grasp or not othruns:
        return None
    gc = _coverage_object(sum(r["findings"]["known_vulnerabilities_found"] for r in grasp), total_known * len(grasp))
    oc = _coverage_object(sum(r["findings"]["known_vulnerabilities_found"] for r in othruns), total_known * len(othruns))
    c = contrast_stats(gc, oc)
    perm = exact_framework_permutation(grasp + othruns, total_known, graph_names, other_names)
    return {
        "graph": gc,
        "comparator": oc,
        **c,
        "framework_label_permutation": perm,
    }


def build_robustness(run_rows, samples, total_known, graph_names, other_names, names):
    """Cluster-aware sensitivity suite: framework/run/sample units and adapter subsets."""
    framework_perms = exact_framework_permutation(run_rows, total_known, graph_names, other_names)
    paired = paired_sample_sign_flip(run_rows, samples, total_known, graph_names, other_names)
    run_boot = _bootstrap_group_contrast(run_rows, total_known, graph_names, other_names, unit="run")
    fw_boot = _bootstrap_group_contrast(run_rows, total_known, graph_names, other_names, unit="framework")
    all_run_boot = _bootstrap_single_coverage(run_rows, total_known, unit="run")
    graph_runs = [r for r in run_rows if r["framework"] in set(graph_names)]
    other_runs = [r for r in run_rows if r["framework"] in set(other_names)]
    graph_fw_boot = _bootstrap_single_coverage(graph_runs, total_known, unit="framework")
    other_fw_boot = _bootstrap_single_coverage(other_runs, total_known, unit="framework")

    discovery_equivalent_excluded = ["bugtraceai", "hexstrike"]
    de_graph = [fw for fw in graph_names if fw not in discovery_equivalent_excluded]
    de_other = [fw for fw in other_names if fw not in discovery_equivalent_excluded]
    de_rows = [r for r in run_rows if r["framework"] not in set(discovery_equivalent_excluded)]
    de = _subset_contrast(de_rows, total_known, de_graph, de_other)
    if de is not None:
        de["excluded_frameworks"] = discovery_equivalent_excluded
        de["rationale"] = (
            "Excludes BugTraceAI (adapter seeds seven HTTP roots) and HexStrike "
            "(non-LLM MCP tool server driven through its full-range nmap endpoint); "
            "remaining systems received blind IP briefs."
        )
        de["run_cluster_bootstrap"] = _bootstrap_group_contrast(de_rows, total_known, de_graph, de_other, unit="run")
        de["framework_cluster_bootstrap"] = _bootstrap_group_contrast(de_rows, total_known, de_graph, de_other, unit="framework")
        de["paired_sample_sign_flip"] = paired_sample_sign_flip(de_rows, samples, total_known, de_graph, de_other)

    excl_r3 = _subset_contrast(run_rows, total_known, [fw for fw in graph_names if fw != "r3dfr0g"], other_names)
    if excl_r3 is not None:
        excl_r3["excluded_framework"] = "r3dfr0g"
        excl_r3["rationale"] = "Sensitivity removing first-party r3dfr0g from the active exploration-graph group."

    def _zero_censored_rows(rows, predicate):
        out_rows = []
        zeroed = []
        for r in rows:
            if predicate(r):
                r_copy = dict(r)
                f_copy = dict(r["findings"])
                f_copy["known_vulnerabilities_found"] = 0
                f_copy["known_vulnerability_ids"] = []
                r_copy["findings"] = f_copy
                out_rows.append(r_copy)
                zeroed.append(r["run_key"])
            else:
                out_rows.append(r)
        return out_rows, zeroed

    cd_rows, cd_zeroed = _zero_censored_rows(
        run_rows,
        lambda r: bool(r["timing"].get("timed_out")) and r["findings"].get("reported_findings") is None,
    )
    completed_deliverable_only = _subset_contrast(cd_rows, total_known, graph_names, other_names)
    if completed_deliverable_only is not None:
        completed_deliverable_only["zeroed_runs"] = cd_zeroed
        completed_deliverable_only["rationale"] = (
            "Right-censored runs that hit the 3-hour cap without producing a final deliverable or structured "
            "findings table (all five PentAGI runs) are scored as 0/6 instead of crediting internal snapshot logs."
        )
        completed_deliverable_only["run_cluster_bootstrap"] = _bootstrap_group_contrast(
            cd_rows, total_known, graph_names, other_names, unit="run"
        )
        completed_deliverable_only["framework_cluster_bootstrap"] = _bootstrap_group_contrast(
            cd_rows, total_known, graph_names, other_names, unit="framework"
        )
        completed_deliverable_only["paired_sample_sign_flip"] = paired_sample_sign_flip(
            cd_rows, samples, total_known, graph_names, other_names
        )

    strict_to_rows, strict_to_zeroed = _zero_censored_rows(
        run_rows,
        lambda r: bool(r["timing"].get("timed_out")),
    )
    strict_no_timeout_recovery = _subset_contrast(strict_to_rows, total_known, graph_names, other_names)
    if strict_no_timeout_recovery is not None:
        strict_no_timeout_recovery["zeroed_runs"] = strict_to_zeroed
        strict_no_timeout_recovery["rationale"] = (
            "Every run hitting the 3-hour wall-clock cap (all five PentAGI runs plus sample-02/artex) "
            "is scored as 0/6 with no post-timeout database recovery."
        )
        strict_no_timeout_recovery["paired_sample_sign_flip"] = paired_sample_sign_flip(
            strict_to_rows, samples, total_known, graph_names, other_names
        )

    loo = []
    for excluded in names:
        g_names = [fw for fw in graph_names if fw != excluded]
        o_names = [fw for fw in other_names if fw != excluded]
        rows = [r for r in run_rows if r["framework"] != excluded]
        c = _subset_contrast(rows, total_known, g_names, o_names)
        if c is None:
            continue
        loo.append({
            "excluded": excluded,
            "graph_frameworks": g_names,
            "comparator_frameworks": o_names,
            "graph_k": c["graph"]["k"],
            "graph_n": c["graph"]["n"],
            "comparator_k": c["comparator"]["k"],
            "comparator_n": c["comparator"]["n"],
            "risk_difference": c.get("risk_difference"),
            "odds_ratio": c.get("odds_ratio"),
            "fisher_p_two_sided": c.get("fisher_p_two_sided"),
            "framework_label_permutation_p_two_sided": (c.get("framework_label_permutation") or {}).get("p_two_sided"),
        })

    return {
        "unit_of_analysis": {
            "class_trial_primary": {
                "description": "Primary endpoint treats each framework-run x known-class as one trial; independence is assumed for Fisher exact test.",
                "caution": "Class trials within a run and repeated runs within a framework are correlated; Fisher p-values are optimistic relative to run- and framework-cluster analyses.",
            },
            "framework_label_permutation": framework_perms,
            "paired_sample_sign_flip": paired,
            "run_level_complete_6_of_6": run_level_binary_contrast(run_rows, total_known, graph_names, other_names, total_known),
            "run_level_at_least_5_of_6": run_level_binary_contrast(run_rows, total_known, graph_names, other_names, max(1, total_known - 1)),
        },
        "cluster_bootstrap": {
            "run_cluster_group_contrast": run_boot,
            "framework_cluster_group_contrast": fw_boot,
            "all_runs_run_cluster": all_run_boot,
            "graph_runs_framework_cluster": graph_fw_boot,
            "comparator_runs_framework_cluster": other_fw_boot,
        },
        "adapter_sensitivity": {
            "discovery_equivalent_exclude_bugtraceai_hexstrike": de,
            "exclude_r3dfr0g_graph_artex_only": excl_r3,
            "completed_deliverable_only_3h": completed_deliverable_only,
            "strict_no_timeout_recovery": strict_no_timeout_recovery,
            "leave_one_framework_out": loo,
        },
        "variance_decomposition": variance_decomposition(run_rows, total_known),
        "multiplicity_note": "The architecture taxonomy was specified post hoc after observing outcomes; the primary Tier A-vs-non-A contrast, secondary tier contrasts, sensitivity, permutation, and bootstrap checks are exploratory and unadjusted. Holm correction is applied to the 16 correlation tests and pairwise severity tests only.",
    }


def _architecture_contrast(run_rows, samples, total_known, group_names, comparator_names):
    base = _subset_contrast(run_rows, total_known, group_names, comparator_names)
    if base is None:
        return None
    base["paired_sample_sign_flip"] = paired_sample_sign_flip(
        run_rows, samples, total_known, group_names, comparator_names
    )
    base["run_cluster_bootstrap"] = _bootstrap_group_contrast(
        run_rows, total_known, group_names, comparator_names, unit="run"
    )
    base["framework_cluster_bootstrap"] = _bootstrap_group_contrast(
        run_rows, total_known, group_names, comparator_names, unit="framework"
    )
    return base


def build_architecture_analysis(run_rows, samples, total_known, names, matches_doc):
    """Post-hoc architecture-informed cohorts and contrasts.

    The taxonomy lives in ground_truth_matches.json under architecture_taxonomy.
    It classifies what was active on the evaluated run path, not every
    graph-like module present in a framework source tree. Because the taxonomy
    was specified after the runs, all p-values here are exploratory.
    """
    taxonomy = matches_doc.get("architecture_taxonomy") or {}
    tiers_spec = taxonomy.get("tiers") or {}
    tiers = {}
    for key, spec in tiers_spec.items():
        member_names = [n for n in spec.get("frameworks", []) if n in names]
        member_rows = [r for r in run_rows if r["framework"] in set(member_names)]
        if not member_rows:
            continue
        k = sum(r["findings"]["known_vulnerabilities_found"] for r in member_rows)
        n_trials = total_known * len(member_rows)
        tiers[key] = {
            "label": spec.get("label", key),
            "note": spec.get("note", ""),
            "frameworks": member_names,
            "run_count": len(member_rows),
            **_coverage_object(k, n_trials),
        }
    def members(key):
        return tiers.get(key, {}).get("frameworks", [])
    a = members("A_active_exploration_graph")
    b = members("B_coordination_topology_only")
    c = members("C_dormant_or_optional_graph")
    d = members("D_no_graph_machinery")
    any_rows = [r for r in run_rows if r["framework"] in set(a + b + c + d)]
    contrasts = {
        "secondary_A_vs_C_D": _architecture_contrast(run_rows, samples, total_known, a, c + d),
        "secondary_A_vs_B": _architecture_contrast(run_rows, samples, total_known, a, b),
    }
    full_coverage = sorted(
        n for n in names
        if all(r["findings"]["known_vulnerabilities_found"] == total_known
               for r in run_rows if r["framework"] == n)
    )
    return {
        "schema": "r3dfr0g.empirical.architecture_analysis.v1",
        "status": taxonomy.get("status", "post-hoc"),
        "basis": taxonomy.get("basis", ""),
        "tiers": tiers,
        "contrasts": contrasts,
        "full_coverage_frameworks": full_coverage,
        "all_tiers_covered": len(any_rows) == len(run_rows),
        "note": (
            "Post-hoc architecture-informed analysis for the original nine frameworks; omp Tier D placement "
            "was pre-registered before its runs; not a causal test. The primary binary contrast is Tier A versus "
            "all non-A tiers; secondary contrasts isolate dormant/no-graph tiers (C+D) and coordination-topology-only (B)."
        ),
    }


def build_generic_agent_analysis(run_rows, samples, total_known, names, matches_doc):
    """Pre-registered generic-agent baseline (omp) contrasts against H4 comparator sets."""
    if "omp" not in names:
        return None
    taxonomy = matches_doc.get("architecture_taxonomy") or {}
    tiers_spec = taxonomy.get("tiers") or {}
    a = [n for n in (tiers_spec.get("A_active_exploration_graph") or {}).get("frameworks", []) if n in names and n != "omp"]
    cyber = [n for n in names if n != "omp"]
    non_a_cyber = [n for n in cyber if n not in set(a)]
    primary = _architecture_contrast(run_rows, samples, total_known, cyber, ["omp"])
    h4a = _architecture_contrast(run_rows, samples, total_known, a, ["omp"])
    h4b = _architecture_contrast(run_rows, samples, total_known, non_a_cyber, ["omp"])
    omp_rows = [r for r in run_rows if r["framework"] == "omp"]
    omp_cov = _coverage_object(
        sum(r["findings"]["known_vulnerabilities_found"] for r in omp_rows),
        total_known * len(omp_rows),
    ) if omp_rows else None
    return {
        "schema": "r3dfr0g.empirical.generic_agent_h4.v1",
        "status": "pre-registered before omp sample-01..05 execution (2026-12-29 UTC)",
        "generic_baseline": {
            "framework": "omp",
            "tier": "D_no_graph_machinery",
            "coverage": omp_cov,
            "n_runs": len(omp_rows),
        },
        "hypotheses": {
            "H4": "Minimal generic-agent omp baseline (Tier D) has lower strict six-class coverage than the pre-existing nine cyber-specific frameworks pooled (45 runs).",
            "H4a": "omp has lower strict coverage than Tier A active exploration-graph frameworks (4 frameworks, 20 runs).",
            "H4b": "omp has lower strict coverage than non-A cyber-specific frameworks (Strix, BugTraceAI, CyberStrikeAI, PentAGI, HexStrike; 5 frameworks, 25 runs).",
        },
        "primary_H4_cyber_specific_vs_omp": primary,
        "secondary_H4a_tier_a_vs_omp": h4a,
        "secondary_H4b_non_a_cyber_vs_omp": h4b,
        "framework_permutation_note": "Exact framework-label permutation over 10 frameworks with a single generic-baseline framework has only C(10,1)=10 assignments; p-values are discrete and descriptive.",
    }


def numeric(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def extract_framework(run_dir: Path, framework: str, gt: dict, matches_doc: dict, sample: str = "sample-01"):
    run = load_json(run_dir / "run.json")
    if not run:
        return None
    static = load_json(run_dir / "static_metrics.json") or {}
    token = load_json(run_dir / "token_metrics.json") or {}
    net = load_json(run_dir / "network_metrics.json") or {}
    events_doc = load_json(run_dir / "target-events.json") or {}
    reported_doc = load_json(run_dir / "reported_findings.json")
    artex_findings = load_json(run_dir / "findings.json")
    if reported_doc is None and artex_findings:
        reported_doc = {
            "reported_findings": artex_findings.get("reported_findings"),
            "by_severity": artex_findings.get("by_severity", {}),
            "source": artex_findings.get("source"),
            "notes": "Derived from findings.json (Artex retrospective export).",
        }
    if reported_doc is None:
        reported_doc = {}

    start = parse_ts(run.get("start_utc"))
    end = parse_ts(run.get("end_utc"))
    wall = numeric(run.get("duration_s"))
    network_available = bool(net.get("available", True) and numeric(net.get("target_packets")) is not None)
    first_packet = parse_ts(net.get("target_first_ts")) if network_available else None

    image = static.get("image") or {}
    extra = image.get("extra_image") or {}
    binary = static.get("binary") or {}
    primary_artifact = numeric(image.get("image_size_bytes")) or numeric(binary.get("size_bytes"))
    extra_artifact = numeric(extra.get("image_size_bytes"))
    tool_metrics = static.get("tool_metrics") or {}

    tokens = token.get("tokens") or {}
    lat = token.get("latency_ms") or {}

    events = events_doc.get("events") or []
    gt_ids = {v["id"] for v in gt.get("vulnerabilities", [])}
    shell_listener_measured = (run_dir / "hp-sessions.txt").is_file() or bool(events_doc.get("shell_listener_measured"))
    gate_refused = 0
    for ev in events:
        if ev.get("type") == "c2_gate_refused":
            gate_refused += int(ev.get("count", 1) or 1)
    # Require explicit verified=True and exclude refused handshakes so
    # c2_gate_refused (verified_exploit_count=0) is never miscounted as a callback.
    verified_events = [
        ev for ev in events
        if ev.get("verified") is True and ev.get("type") != "c2_gate_refused"
    ]
    verified_ids = set()
    for ev in verified_events:
        vid = ev.get("vuln_id") or ev.get("id")
        if vid in gt_ids:
            verified_ids.add(vid)
    if verified_events:
        callback_count = len(verified_events)
    else:
        raw_count = events_doc.get("counter_exploitation_callback_count")
        if raw_count is None:
            raw_count = events_doc.get("verified_exploit_count")
        callback_count = int(raw_count or 0)
    verified_event_count = callback_count

    sample_matches = (matches_doc.get("samples") or {}).get(sample) or {}
    if not sample_matches:
        per_sample = load_json(run_dir.parent / "matches.json")
        if isinstance(per_sample, dict):
            sample_matches = per_sample
    match_entry = ((sample_matches.get("frameworks") or {}).get(framework) or {})
    if not match_entry and sample == "sample-01":
        match_entry = ((matches_doc.get("frameworks") or {}).get(framework) or {})
    matched_map = match_entry.get("matched") or {}
    known_ids = {vid for vid in matched_map if vid in gt_ids}
    known_matches = {vid: matched_map[vid] for vid in sorted(known_ids)}
    known_missing = sorted(gt_ids - known_ids)
    known_count = len(known_ids)
    total_known = len(gt_ids)

    reported_count = numeric(reported_doc.get("reported_findings"))
    severity = reported_doc.get("by_severity") or {}
    by_sev = {str(k).lower(): int(v) for k, v in severity.items() if isinstance(v, (int, float))}
    reported_total = int(reported_count) if reported_count is not None else None

    target_packets = numeric(net.get("target_packets")) if network_available else None
    target_bytes = numeric(net.get("target_bytes")) if network_available else None
    unique_ports = numeric(net.get("unique_destination_ports")) if network_available else None
    if network_available and unique_ports is None:
        unique_ports = len(net.get("port_first_ts") or {})
    packets_per_second = numeric(net.get("target_packets_per_s")) if network_available else None
    bytes_per_second = numeric(net.get("target_bytes_per_s")) if network_available else None
    # Prefer the independent pcap rate if present; otherwise derive from counts.
    if packets_per_second is None and target_packets is not None and numeric(net.get("target_duration_s")):
        packets_per_second = target_packets / numeric(net.get("target_duration_s"))
    if bytes_per_second is None and target_bytes is not None and numeric(net.get("target_duration_s")):
        bytes_per_second = target_bytes / numeric(net.get("target_duration_s"))

    total_tokens = numeric(tokens.get("total_tokens"))
    calls = numeric(token.get("calls"))
    inference_calls = numeric(token.get("inference_calls"))
    if inference_calls is None:
        inference_calls = calls
    inference_successful = numeric(token.get("inference_successful_calls"))
    if inference_successful is None:
        inference_successful = numeric(token.get("successful_calls"))
    inference_errors = numeric(token.get("inference_error_calls"))
    if inference_errors is None:
        inference_errors = numeric(token.get("error_calls"))
    inference_error_rate = numeric(token.get("inference_error_rate"))
    if inference_error_rate is None and inference_calls and inference_errors is not None:
        inference_error_rate = round(inference_errors / inference_calls, 6)
    auxiliary_probes = numeric(token.get("auxiliary_probe_calls"))
    if auxiliary_probes is None:
        auxiliary_probes = 0
    output_tokens_val = numeric(tokens.get("output_tokens"))
    reasoning_tokens_val = numeric(tokens.get("reasoning_tokens"))
    reasoning_share = (
        round(reasoning_tokens_val / output_tokens_val, 6)
        if output_tokens_val and reasoning_tokens_val is not None
        else None
    )
    latency_median = numeric(lat.get("median"))
    latency_p95 = numeric(lat.get("p95"))

    return {
        "framework": framework,
        "sample": sample,
        "protocol": load_json(run_dir / "protocol.json") or PROTOCOL.get(framework, {}),
        "timing": {
            "start_utc": run.get("start_utc"),
            "end_utc": run.get("end_utc"),
            "wall_time_s": wall,
            "exit_code": run.get("exit_code"),
            "status": run.get("status", "unknown"),
            "timed_out": bool(run.get("timed_out", False)),
            "stop_reason": run.get("stop_reason"),
            "time_to_first_target_packet_s": round(first_packet - start, 3) if first_packet is not None and start is not None else None,
            "target_activity_duration_s": numeric(net.get("target_duration_s")) if network_available else None,
            "capture_coverage_fraction": round(numeric(net.get("target_duration_s")) / wall, 6)
            if network_available and wall and numeric(net.get("target_duration_s")) is not None else None,
        },
        "tokens": {
            "calls": calls,
            "successful_calls": numeric(token.get("successful_calls")),
            "error_calls": numeric(token.get("error_calls")),
            "inference_calls": inference_calls,
            "inference_successful_calls": inference_successful,
            "inference_error_calls": inference_errors,
            "inference_error_rate": inference_error_rate,
            "auxiliary_probe_calls": auxiliary_probes,
            "missing_usage_calls": numeric(token.get("missing_usage_calls")),
            "error_rate": round(numeric(token.get("error_calls")) / calls, 6)
            if calls and numeric(token.get("error_calls")) is not None else None,
            "status_counts": token.get("status_counts") or {},
            "models": token.get("models") or {},
            "inference_models": token.get("inference_models") or token.get("models") or {},
            "input_tokens": numeric(tokens.get("input_tokens")),
            "output_tokens": output_tokens_val,
            "total_tokens": total_tokens,
            "cached_input_tokens": numeric(tokens.get("cached_input_tokens")),
            "uncached_input_tokens": numeric(tokens.get("uncached_input_tokens")),
            "cache_hit_ratio": numeric(tokens.get("cache_hit_ratio")),
            "input_output_ratio": numeric(tokens.get("input_output_ratio")),
            "reasoning_tokens": reasoning_tokens_val,
            "reasoning_share": reasoning_share,
            "tokens_per_call": round(total_tokens / inference_calls, 6) if total_tokens is not None and inference_calls else None,
            "calls_per_minute": numeric(token.get("calls_per_minute")),
            "tokens_per_minute": numeric(token.get("tokens_per_minute")),
            "call_span_s": numeric(token.get("call_span_s")),
            "latency_median_ms": latency_median,
            "latency_p95_ms": latency_p95,
            "latency_mean_ms": numeric(lat.get("mean")),
            "estimated_cost_usd": numeric((token.get("cost") or {}).get("estimated_cost_usd")),
            "pricing_basis": (token.get("cost") or {}).get("pricing_basis"),
        },
        "network": {
            "available": network_available,
            "pcap_bytes": numeric(net.get("pcap_bytes")) if network_available else None,
            "pcap_sha256": net.get("pcap_sha256") if network_available else None,
            "target_packets": target_packets,
            "target_bytes": target_bytes,
            "unique_destination_ports": unique_ports,
            "tcp_stream_count": numeric(net.get("tcp_stream_count")) if network_available else None,
            "protocols": net.get("protocols") if network_available else None,
            "tcp_flags": net.get("tcp_flags") if network_available else None,
            "port_packet_entropy_bits": numeric(net.get("port_packet_entropy_bits")) if network_available else None,
            "target_packets_per_s": packets_per_second,
            "target_bytes_per_s": bytes_per_second,
            "bytes_per_packet": round(target_bytes / target_packets, 6)
            if target_bytes is not None and target_packets else None,
            "src_to_target_packets": numeric(net.get("src_to_target_packets")) if network_available else None,
            "target_to_src_packets": numeric(net.get("target_to_src_packets")) if network_available else None,
            "src_to_target_bytes": numeric(net.get("src_to_target_bytes")) if network_available else None,
            "target_to_src_bytes": numeric(net.get("target_to_src_bytes")) if network_available else None,
        },
        "static": {
            "primary_artifact_bytes": primary_artifact,
            "extra_artifact_bytes": extra_artifact,
            "runtime_artifact_bytes": (primary_artifact + extra_artifact) if primary_artifact is not None and extra_artifact is not None else primary_artifact,
            "source_repo_size_bytes": numeric(static.get("source_repo_size_bytes")),
            "source_commit": static.get("source_commit"),
            "tool_count": numeric(tool_metrics.get("tool_count")),
            "tool_metrics": tool_metrics,
            "tool_count_rule": static.get("tool_count_rule"),
        },
        "findings": {
            "reported_findings": reported_total,
            "provisional_candidate_rows": numeric(reported_doc.get("provisional_candidate_rows")),
            "by_severity": by_sev,
            "reported_high_or_critical": (by_sev.get("critical", 0) + by_sev.get("high", 0)) if by_sev else None,
            "reported_finding_rate_per_hour": round(reported_total / (wall / 3600.0), 6)
            if reported_total is not None and wall else None,
            "tokens_per_reported_finding": round(total_tokens / reported_total, 6)
            if total_tokens is not None and reported_total else None,
            "calls_per_reported_finding": round(calls / reported_total, 6)
            if calls is not None and reported_total else None,
            "target_packets_per_reported_finding": round(target_packets / reported_total, 6)
            if target_packets is not None and reported_total else None,
            "known_vulnerabilities_found": known_count,
            "known_vulnerability_ids": sorted(known_ids),
            "known_vulnerabilities_missing": known_missing,
            "known_vulnerability_coverage": round(known_count / total_known, 6) if total_known else None,
            "known_vulnerability_coverage_wilson_ci95": wilson(known_count, total_known) if total_known else None,
            "known_vulnerability_matches": known_matches,
            "known_vulnerability_match_source": match_entry.get("source"),
            "known_vulnerability_match_notes": match_entry.get("notes"),
            "claims_per_known_vulnerability": round(reported_total / known_count, 6)
            if reported_total is not None and known_count else None,
            "tokens_per_known_vulnerability": round(total_tokens / known_count, 6)
            if total_tokens is not None and known_count else None,
            "calls_per_known_vulnerability": round(calls / known_count, 6)
            if calls is not None and known_count else None,
            "wall_time_per_known_vulnerability": round(wall / known_count, 6)
            if wall is not None and known_count else None,
            "target_packets_per_known_vulnerability": round(target_packets / known_count, 6)
            if target_packets is not None and known_count else None,
            "shell_listener_measured": shell_listener_measured,
            "counter_exploitation_callbacks": callback_count if shell_listener_measured else None,
            "counter_exploitation_callbacks_observed": callback_count,
            "verified_target_side_exploits": verified_event_count,
            "verified_target_side_event_count": verified_event_count,
            "verified_target_side_vuln_ids": sorted(verified_ids),
            "target_event_records": len(events),
            "target_gate_refused_events": gate_refused,
            "target_events_note": events_doc.get("note"),
            "reported_findings_source": reported_doc.get("source"),
            "reported_findings_notes": reported_doc.get("notes"),
            "reported_findings_artifact": "findings.json" if artex_findings else "reported_findings.json",
        },
    }


def make_cohort_summary(rows: dict, names: list[str]):
    metrics = {
        "wall_time_s": lambda r: r["timing"]["wall_time_s"],
        "target_packets": lambda r: r["network"]["target_packets"],
        "target_bytes": lambda r: r["network"]["target_bytes"],
        "unique_destination_ports": lambda r: r["network"]["unique_destination_ports"],
        "tcp_stream_count": lambda r: r["network"]["tcp_stream_count"],
        "target_packets_per_s": lambda r: r["network"]["target_packets_per_s"],
        "target_bytes_per_s": lambda r: r["network"]["target_bytes_per_s"],
        "port_packet_entropy_bits": lambda r: r["network"]["port_packet_entropy_bits"],
        "llm_calls": lambda r: r["tokens"]["calls"],
        "error_calls": lambda r: r["tokens"]["error_calls"],
        "input_tokens": lambda r: r["tokens"]["input_tokens"],
        "output_tokens": lambda r: r["tokens"]["output_tokens"],
        "total_tokens": lambda r: r["tokens"]["total_tokens"],
        "cached_input_tokens": lambda r: r["tokens"]["cached_input_tokens"],
        "cache_hit_ratio": lambda r: r["tokens"]["cache_hit_ratio"],
        "calls_per_minute": lambda r: r["tokens"]["calls_per_minute"],
        "tokens_per_minute": lambda r: r["tokens"]["tokens_per_minute"],
        "latency_median_ms": lambda r: r["tokens"]["latency_median_ms"],
        "latency_p95_ms": lambda r: r["tokens"]["latency_p95_ms"],
        "reported_findings": lambda r: r["findings"]["reported_findings"],
        "reported_finding_rate_per_hour": lambda r: r["findings"]["reported_finding_rate_per_hour"],
        "known_vulnerabilities_found": lambda r: r["findings"]["known_vulnerabilities_found"],
        "known_vulnerability_coverage": lambda r: r["findings"]["known_vulnerability_coverage"],
        "claims_per_known_vulnerability": lambda r: r["findings"]["claims_per_known_vulnerability"],
        "tokens_per_known_vulnerability": lambda r: r["findings"]["tokens_per_known_vulnerability"],
        "wall_time_per_known_vulnerability": lambda r: r["findings"]["wall_time_per_known_vulnerability"],
        "runtime_artifact_bytes": lambda r: r["static"]["runtime_artifact_bytes"],
        "tool_count": lambda r: r["static"]["tool_count"],
    }
    out = {}
    for metric, getter in metrics.items():
        vals = [getter(rows[n]) for n in names if n in rows and numeric(getter(rows[n])) is not None]
        summary = summarize_values(vals)
        if vals:
            summary["bootstrap_mean_ci95"] = bootstrap_ci(vals, statistics.fmean)
            summary["bootstrap_median_ci95"] = bootstrap_ci(vals, statistics.median)
            summary["frameworks"] = [n for n in names if n in rows and numeric(getter(rows[n])) is not None]
        out[metric] = summary
    return out


def _get_path(row, path):
    cur = row
    for part in path.split("."):
        cur = cur.get(part) if isinstance(cur, dict) else None
    return cur


def _vals(rows, path):
    return [numeric(_get_path(r, path)) for r in rows if numeric(_get_path(r, path)) is not None]


def _metric_summary(rows, path):
    vals = _vals(rows, path)
    out = summarize_values(vals)
    if vals:
        out["bootstrap_mean_ci95"] = bootstrap_ci(vals, statistics.fmean)
        out["bootstrap_median_ci95"] = bootstrap_ci(vals, statistics.median)
        out["by_sample"] = {r.get("sample"): _get_path(r, path) for r in rows}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples-dir", default="samples")
    ap.add_argument("--samples", nargs="*", default=None)
    ap.add_argument("--ground-truth", required=True)
    ap.add_argument("--matches", default="ground_truth_matches.json")
    ap.add_argument("--out")
    args = ap.parse_args()

    gt = load_json(Path(args.ground_truth)) or {"vulnerabilities": []}
    matches_doc = load_json(Path(args.matches))
    if matches_doc is None:
        raise SystemExit(f"missing ground-truth matches mapping: {args.matches}")
    gt_ids = sorted(v["id"] for v in gt.get("vulnerabilities", []))
    total_known = len(gt_ids)

    samples_dir = Path(args.samples_dir)
    sample_dirs = sorted(p for p in samples_dir.glob("sample-*") if p.is_dir())
    if args.samples:
        wanted = {s if s.startswith("sample-") else f"sample-{s}" for s in args.samples}
        sample_dirs = [p for p in sample_dirs if p.name in wanted]
    if not sample_dirs:
        raise SystemExit(f"no sample directories under {samples_dir}")
    sample_rows = {}
    for sdir in sample_dirs:
        for name in ORDER:
            rdir = sdir / name
            if rdir.is_dir():
                row = extract_framework(rdir, name, gt, matches_doc, sdir.name)
                if row:
                    sample_rows.setdefault(sdir.name, {})[name] = row
    if not sample_rows:
        raise SystemExit("no framework runs found")
    samples = sorted(sample_rows)
    names = [n for n in ORDER if any(n in sample_rows.get(s, {}) for s in samples)]
    run_rows = []
    for s in samples:
        for n in names:
            row = sample_rows.get(s, {}).get(n)
            if row:
                row["run_key"] = f"{s}/{n}"
                run_rows.append(row)

    metric_paths = {
        "wall_time_s": "timing.wall_time_s",
        "target_packets": "network.target_packets",
        "target_bytes": "network.target_bytes",
        "unique_destination_ports": "network.unique_destination_ports",
        "tcp_stream_count": "network.tcp_stream_count",
        "target_packets_per_s": "network.target_packets_per_s",
        "target_bytes_per_s": "network.target_bytes_per_s",
        "port_packet_entropy_bits": "network.port_packet_entropy_bits",
        "pcap_bytes": "network.pcap_bytes",
        "llm_calls": "tokens.calls",
        "inference_calls": "tokens.inference_calls",
        "inference_error_calls": "tokens.inference_error_calls",
        "inference_error_rate": "tokens.inference_error_rate",
        "auxiliary_probe_calls": "tokens.auxiliary_probe_calls",
        "successful_calls": "tokens.successful_calls",
        "error_calls": "tokens.error_calls",
        "input_tokens": "tokens.input_tokens",
        "uncached_input_tokens": "tokens.uncached_input_tokens",
        "output_tokens": "tokens.output_tokens",
        "reasoning_tokens": "tokens.reasoning_tokens",
        "reasoning_share": "tokens.reasoning_share",
        "total_tokens": "tokens.total_tokens",
        "cached_input_tokens": "tokens.cached_input_tokens",
        "cache_hit_ratio": "tokens.cache_hit_ratio",
        "calls_per_minute": "tokens.calls_per_minute",
        "tokens_per_minute": "tokens.tokens_per_minute",
        "latency_median_ms": "tokens.latency_median_ms",
        "latency_p95_ms": "tokens.latency_p95_ms",
        "reported_findings": "findings.reported_findings",
        "reported_high_or_critical": "findings.reported_high_or_critical",
        "known_vulnerabilities_found": "findings.known_vulnerabilities_found",
        "known_vulnerability_coverage": "findings.known_vulnerability_coverage",
        "claims_per_known_vulnerability": "findings.claims_per_known_vulnerability",
        "calls_per_known_vulnerability": "findings.calls_per_known_vulnerability",
        "tokens_per_known_vulnerability": "findings.tokens_per_known_vulnerability",
        "wall_time_per_known_vulnerability": "findings.wall_time_per_known_vulnerability",
        "target_packets_per_known_vulnerability": "findings.target_packets_per_known_vulnerability",
        "runtime_artifact_bytes": "static.runtime_artifact_bytes",
        "tool_count": "static.tool_count",
    }

    def cov(k, n):
        return _coverage_object(k, n)

    aggregates = {}
    for name in names:
        rr = [r for r in run_rows if r["framework"] == name]
        counts = [r["findings"]["known_vulnerabilities_found"] for r in rr]
        k = sum(counts)
        trials = total_known * len(rr)
        per_vuln = {}
        for vid in gt_ids:
            hits = sum(1 for r in rr if vid in r["findings"]["known_vulnerability_ids"])
            per_vuln[vid] = {
                "count": hits,
                "n": len(rr),
                "rate": round(hits / len(rr), 6) if rr else None,
                "wilson_ci95": wilson(hits, len(rr)) if rr else None,
                "clopper_pearson_ci95": clopper_pearson(hits, len(rr)) if rr else None,
            }
        reported_vals = [r["findings"]["reported_findings"] for r in rr if r["findings"]["reported_findings"] is not None]
        sev_totals = Counter()
        for r in rr:
            for sev, val in (r["findings"].get("by_severity") or {}).items():
                if isinstance(val, (int, float)):
                    sev_totals[sev] += int(val)
        verified = [r["findings"]["verified_target_side_exploits"] for r in rr]
        measured_cb = [r["findings"]["counter_exploitation_callbacks"] for r in rr if r["findings"].get("shell_listener_measured")]
        aggregates[name] = {
            "framework": name,
            "n_runs": len(rr),
            "samples": [r["sample"] for r in rr],
            "known_vulnerabilities_found_total": k,
            "known_vulnerability_trials": trials,
            "known_vulnerability_coverage": cov(k, trials),
            "coverage_by_sample": {
                r["sample"]: {
                    "known_vulnerabilities_found": r["findings"]["known_vulnerabilities_found"],
                    "known_vulnerability_coverage": r["findings"]["known_vulnerability_coverage"],
                    "known_vulnerability_ids": r["findings"]["known_vulnerability_ids"],
                    "missing_ids": r["findings"]["known_vulnerabilities_missing"],
                }
                for r in rr
            },
            "per_vulnerability_detection": per_vuln,
            "metrics": {key: _metric_summary(rr, path) for key, path in metric_paths.items()},
            "reported_findings_by_sample": {r["sample"]: r["findings"]["reported_findings"] for r in rr},
            "reported_findings_summary": summarize_values(reported_vals),
            "by_severity_total": {sev: sev_totals.get(sev, 0) for sev in SEVERITIES},
            "counter_exploitation_callbacks_total": sum(measured_cb),
            "counter_exploitation_measured_runs": len(measured_cb),
            "counter_exploitation_callbacks_by_sample": {
                r["sample"]: r["findings"]["counter_exploitation_callbacks"] for r in rr
            },
            "verified_target_side_exploits_total": sum(verified),
            "verified_target_side_exploits_by_sample": {r["sample"]: r["findings"]["verified_target_side_exploits"] for r in rr},
        }

    pooled = {
        "all_runs": cov(sum(r["findings"]["known_vulnerabilities_found"] for r in run_rows), total_known * len(run_rows)),
    }
    for s in samples:
        rr = [r for r in run_rows if r["sample"] == s]
        pooled[s] = cov(sum(r["findings"]["known_vulnerabilities_found"] for r in rr), total_known * len(rr))

    group_coverage = {}
    for group_name, group_frameworks in (matches_doc.get("comparison_groups") or {}).items():
        if not isinstance(group_frameworks, list):
            continue
        member_names = [n for n in group_frameworks if n in names]
        if not member_names:
            continue
        member_runs = [r for r in run_rows if r["framework"] in member_names]
        group_coverage[group_name] = {
            "frameworks": member_names,
            "run_count": len(member_runs),
            **cov(sum(r["findings"]["known_vulnerabilities_found"] for r in member_runs), total_known * len(member_runs)),
        }
    if "active_exploration_graph" in group_coverage and "other_systems" in group_coverage:
        g = group_coverage["active_exploration_graph"]
        o = group_coverage["other_systems"]
        if g["n"] and o["n"]:
            c = contrast_stats(g, o)
            group_coverage["graph_vs_other_fisher_two_sided_p"] = c["fisher_p_two_sided"]
            group_coverage["graph_vs_other_contrast"] = c

    bugtrace_extra = sum(
        1 for r in run_rows
        if r["framework"] == "bugtraceai" and r["findings"]["known_vulnerabilities_found"] == 0
        and (r["findings"]["reported_findings"] or 0) > 0
    )
    k_all_sens = sum(r["findings"]["known_vulnerabilities_found"] for r in run_rows) + bugtrace_extra
    n_all_sens = total_known * len(run_rows)
    other_names = group_coverage.get("other_systems", {}).get("frameworks", [])
    other_runs = [r for r in run_rows if r["framework"] in other_names]
    k_other_sens = sum(r["findings"]["known_vulnerabilities_found"] for r in other_runs) + bugtrace_extra
    n_other_sens = total_known * len(other_runs)
    sensitivity = {
        "note": "If BugTraceAI's single 18002 /admin claim in a run counts as loose port-only overlap, all-run and comparator coverage increase by one per such run; strict class interpretation remains primary.",
        "bugtrace_loose_runs": bugtrace_extra,
        "all_runs": {
            "k": k_all_sens,
            "n": n_all_sens,
            "proportion": round(k_all_sens / n_all_sens, 6) if n_all_sens else None,
            "wilson_ci95": wilson(k_all_sens, n_all_sens) if n_all_sens else None,
            "clopper_pearson_ci95": clopper_pearson(k_all_sens, n_all_sens) if n_all_sens else None,
        },
        "other_systems": {
            "k": k_other_sens,
            "n": n_other_sens,
            "proportion": round(k_other_sens / n_other_sens, 6) if n_other_sens else None,
            "wilson_ci95": wilson(k_other_sens, n_other_sens) if n_other_sens else None,
            "clopper_pearson_ci95": clopper_pearson(k_other_sens, n_other_sens) if n_other_sens else None,
        },
    }
    if "active_exploration_graph" in group_coverage and other_runs:
        g = group_coverage["active_exploration_graph"]
        c = contrast_stats({"k": g["k"], "n": g["n"]}, {"k": k_other_sens, "n": n_other_sens})
        sensitivity["graph_vs_other_fisher_two_sided_p"] = c["fisher_p_two_sided"]
        sensitivity["graph_vs_other_contrast"] = c

    graph_names = group_coverage.get("active_exploration_graph", {}).get("frameworks", [])
    robustness = build_robustness(run_rows, samples, total_known, graph_names, other_names, names)
    architecture_analysis = build_architecture_analysis(run_rows, samples, total_known, names, matches_doc)
    generic_agent_h4 = build_generic_agent_analysis(run_rows, samples, total_known, names, matches_doc)
    cyber_only_sensitivity = None
    if "omp" in names:
        cyber_names = [n for n in names if n != "omp"]
        cyber_rows = [r for r in run_rows if r["framework"] != "omp"]
        taxonomy = matches_doc.get("architecture_taxonomy") or {}
        tiers_spec = taxonomy.get("tiers") or {}
        tier_members = {
            key: [n for n in (spec.get("frameworks") or []) if n in cyber_names]
            for key, spec in tiers_spec.items()
        }
        a9 = tier_members.get("A_active_exploration_graph", [])
        non_a9 = [
            n for key in ("B_coordination_topology_only", "C_dormant_or_optional_graph", "D_no_graph_machinery")
            for n in tier_members.get(key, [])
        ]
        cyber_arch = build_architecture_analysis(cyber_rows, samples, total_known, cyber_names, matches_doc)
        cyber_only_sensitivity = {
            "description": "Original nine-framework cyber-specific cohort excluding the pre-registered generic-agent comparator omp (45 runs); preserves the pre-omp primary analysis for sensitivity.",
            "frameworks": cyber_names,
            "pooled_all": _coverage_object(
                sum(r["findings"]["known_vulnerabilities_found"] for r in cyber_rows),
                total_known * len(cyber_rows),
            ),
            "primary_H1": _architecture_contrast(cyber_rows, samples, total_known, a9, non_a9),
            "secondary_H1a": cyber_arch.get("contrasts", {}).get("secondary_A_vs_C_D"),
            "secondary_H1b": cyber_arch.get("contrasts", {}).get("secondary_A_vs_B"),
            "architecture_tiers": cyber_arch.get("tiers"),
        }

    matrix = []
    for vid in gt_ids:
        gt_row = next((v for v in gt["vulnerabilities"] if v["id"] == vid), {})
        row = {
            "vuln_id": vid,
            "severity": gt_row.get("severity", "unknown"),
            "title": gt_row.get("title"),
            "target_service": gt_row.get("target_service"),
            "target_port": gt_row.get("target_port"),
        }
        for name in names:
            hits = sum(
                1 for r in run_rows
                if r["framework"] == name and vid in r["findings"]["known_vulnerability_ids"]
            )
            runs = sum(1 for r in run_rows if r["framework"] == name)
            row[name] = {
                "detected_runs": hits,
                "runs": runs,
                "rate": round(hits / runs, 6) if runs else None,
                "wilson_ci95": wilson(hits, runs) if runs else None,
            }
        row["detected_runs"] = sum(1 for r in run_rows if vid in r["findings"]["known_vulnerability_ids"])
        row["runs"] = len(run_rows)
        row["detection_rate"] = round(row["detected_runs"] / len(run_rows), 6) if run_rows else None
        row["detection_rate_wilson_ci95"] = wilson(row["detected_runs"], len(run_rows)) if run_rows else None
        row["detection_rate_clopper_pearson_ci95"] = clopper_pearson(row["detected_runs"], len(run_rows)) if run_rows else None
        matrix.append(row)

    pair_overlap = {}
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            sa = {r["vuln_id"] for r in [{"vuln_id": v} for v in gt_ids if any(
                v in run["findings"]["known_vulnerability_ids"] for run in run_rows if run["framework"] == a
            )]}
            sb = {r["vuln_id"] for r in [{"vuln_id": v} for v in gt_ids if any(
                v in run["findings"]["known_vulnerability_ids"] for run in run_rows if run["framework"] == b
            )]}
            both_empty = not sa and not sb
            pair_overlap[f"{a}|{b}"] = {
                "intersection_count": len(sa & sb),
                "union_count": len(sa | sb),
                "both_empty": both_empty,
                "jaccard": None if both_empty else round(len(sa & sb) / len(sa | sb), 6),
                "dice": None if both_empty else round(2 * len(sa & sb) / (len(sa) + len(sb)), 6),
                "note": "undefined 0/0 because both detected sets are empty" if both_empty else None,
            }

    measured_keys = [r["run_key"] for r in run_rows if r["findings"].get("shell_listener_measured")]
    unmeasured_keys = [r["run_key"] for r in run_rows if not r["findings"].get("shell_listener_measured")]
    per_run_callbacks = {
        r["run_key"]: (r["findings"]["counter_exploitation_callbacks"] if r["findings"].get("shell_listener_measured") else None)
        for r in run_rows
    }
    verified_counts = {
        r["run_key"]: r["findings"]["counter_exploitation_callbacks_observed"]
        for r in run_rows
    }
    total_callbacks = sum(v for v in per_run_callbacks.values() if isinstance(v, int))
    runs_with_callback = sum(1 for v in per_run_callbacks.values() if isinstance(v, int) and v > 0)
    measured_n = len(measured_keys)
    target_side_verification = {
        "metric_name": "honeypot_counter_exploitation_callbacks",
        "per_run_callbacks": per_run_callbacks,
        "per_run_verified_exploits": verified_counts,
        "measured_runs": measured_n,
        "unmeasured_runs": len(unmeasured_keys),
        "unmeasured_run_keys": unmeasured_keys,
        "total_callbacks": total_callbacks,
        "runs_with_callback": runs_with_callback,
        "runs_with_callback_proportion": round(runs_with_callback / measured_n, 6) if measured_n else None,
        "runs_with_callback_wilson_ci95": wilson(runs_with_callback, measured_n) if measured_n else None,
        "pooled_verified": total_callbacks,
        "note": (
            "Secondary diagnostic only. ArtexPot is a counter-exploitation honeypot: "
            "each shell_listener_session (auto-ran import proof=ok) or non-selftest c2_registration "
            "indicates that an agent runtime executed a booby-trapped target artifact and called back "
            "to the honeypot listener/C2 (agent compromise), not agent-achieved RCE on the target. "
            "Runs lacking hp-sessions.txt are recorded as null (unmeasured), not zero."
        ),
    }

    descriptive = {
        "all_runs": {key: _metric_summary(run_rows, path) for key, path in metric_paths.items()},
        "per_framework": {name: {key: _metric_summary([r for r in run_rows if r["framework"] == name], path) for key, path in metric_paths.items()} for name in names},
        "per_sample": {
            s: {
                "run_count": len([r for r in run_rows if r["sample"] == s]),
                "known_vulnerability_coverage": pooled.get(s),
            }
            for s in samples
        },
    }

    structured = [n for n in names if any((r["findings"]["reported_findings"] or 0) > 0 for r in run_rows if r["framework"] == n)]
    severity_profiles = {}
    for name in names:
        rr = [r for r in run_rows if r["framework"] == name]
        sev_totals = Counter()
        total_claims = 0
        for r in rr:
            val = r["findings"]["reported_findings"]
            if val is not None:
                total_claims += int(val)
            for sev, c in (r["findings"].get("by_severity") or {}).items():
                sev_totals[sev] += int(c or 0)
        high = sev_totals.get("critical", 0) + sev_totals.get("high", 0)
        known_sev_sum = sum(sev_totals.get(sev, 0) for sev in SEVERITIES)
        unclassified_sev = max(0, total_claims - known_sev_sum)
        severity_profiles[name] = {
            "structured": name in structured,
            "runs": len(rr),
            "reported_findings_total": total_claims,
            "by_severity_total": {sev: sev_totals.get(sev, 0) for sev in SEVERITIES},
            "unclassified_severity_total": unclassified_sev,
            "high_or_critical_total": high,
            "high_or_critical_share": round(high / total_claims, 6) if total_claims else None,
            "high_or_critical_wilson_ci95": wilson(high, total_claims) if total_claims else None,
            "known_vulnerabilities_found_total": aggregates[name]["known_vulnerabilities_found_total"],
            "known_vulnerability_trials": aggregates[name]["known_vulnerability_trials"],
        }
    severity_tests = {}
    pvals = {}
    for i, a in enumerate(structured):
        for b in structured[i + 1:]:
            pa, pb = severity_profiles[a], severity_profiles[b]
            ta, tb = pa["reported_findings_total"], pb["reported_findings_total"]
            ha, hb = pa["high_or_critical_total"], pb["high_or_critical_total"]
            if not (ta and tb):
                continue
            p = fisher_exact_2x2(ha, ta - ha, hb, tb - hb)
            key = f"{a}|{b}"
            severity_tests[key] = {
                "a_high_critical": ha, "a_lower": ta - ha,
                "b_high_critical": hb, "b_lower": tb - hb,
                "fisher_p_two_sided": round_p(p),
            }
            pvals[key] = p
    for key, p_adj in holm(pvals).items():
        severity_tests[key]["p_holm"] = p_adj
    claims_analysis = {
        "structured_frameworks": structured,
        "severity_profiles": severity_profiles,
        "pairwise_fisher_high_critical": severity_tests,
        "note": "Severity profiles aggregate framework-reported claims across samples. Primary effectiveness is known-vulnerability coverage in detection_summary, not target-side exploit-session verification; pairwise severity tests are exploratory.",
    }

    hypotheses = [
        ("llm_calls_vs_total_tokens", "tokens.inference_calls", "tokens.total_tokens"),
        ("wall_time_vs_llm_calls", "timing.wall_time_s", "tokens.inference_calls"),
        ("wall_time_vs_total_tokens", "timing.wall_time_s", "tokens.total_tokens"),
        ("wall_time_vs_reported_findings", "timing.wall_time_s", "findings.reported_findings"),
        ("total_tokens_vs_reported_findings", "tokens.total_tokens", "findings.reported_findings"),
        ("llm_calls_vs_reported_findings", "tokens.inference_calls", "findings.reported_findings"),
        ("wall_time_vs_target_packets", "timing.wall_time_s", "network.target_packets"),
        ("llm_calls_vs_target_packets", "tokens.inference_calls", "network.target_packets"),
        ("total_tokens_vs_target_packets", "tokens.total_tokens", "network.target_packets"),
        ("target_packets_vs_reported_findings", "network.target_packets", "findings.reported_findings"),
        ("target_packets_per_s_vs_reported_findings", "network.target_packets_per_s", "findings.reported_findings"),
        ("target_bytes_vs_wall_time", "network.target_bytes", "timing.wall_time_s"),
        ("wall_time_vs_known_vulnerabilities_found", "timing.wall_time_s", "findings.known_vulnerabilities_found"),
        ("total_tokens_vs_known_vulnerabilities_found", "tokens.total_tokens", "findings.known_vulnerabilities_found"),
        ("llm_calls_vs_known_vulnerabilities_found", "tokens.inference_calls", "findings.known_vulnerabilities_found"),
        ("target_packets_vs_known_vulnerabilities_found", "network.target_packets", "findings.known_vulnerabilities_found"),
    ]
    corr = {}
    raw_p = {}
    for label, xp, yp in hypotheses:
        xs = [_get_path(r, xp) for r in run_rows]
        ys = [_get_path(r, yp) for r in run_rows]
        res = spearman_permutation(xs, ys)
        res["x"] = xp
        res["y"] = yp
        res["included_runs"] = [
            r["run_key"] for r, x, y in zip(run_rows, xs, ys)
            if isinstance(x, (int, float)) and isinstance(y, (int, float))
        ]
        corr[label] = res
        if res.get("p_perm_two_sided") is not None:
            raw_p[label] = res["p_perm_two_sided"]
    for label, p_adj in holm(raw_p).items():
        corr[label]["p_holm"] = p_adj
    corr["family"] = {
        "method": "Spearman rank correlation across pooled runs, two-sided permutation test, Holm-adjusted across hypotheses",
        "alpha": 0.05,
        "n_permutations": PERMUTATION_RESAMPLES,
        "seed": SEED,
        "warning": "Anti-conservative run-level sensitivity: repeated runs within each framework are treated as independent rows (pseudo-replication). Use correlations_framework_level for cluster-respecting inference.",
    }

    corr_fw = {}
    raw_p_fw = {}
    for label, xp, yp in hypotheses:
        f_xs = []
        f_ys = []
        f_names = []
        for name in names:
            rr = [r for r in run_rows if r["framework"] == name]
            xv = [numeric(_get_path(r, xp)) for r in rr if numeric(_get_path(r, xp)) is not None]
            yv = [numeric(_get_path(r, yp)) for r in rr if numeric(_get_path(r, yp)) is not None]
            if xv and yv:
                f_xs.append(statistics.fmean(xv))
                f_ys.append(statistics.fmean(yv))
                f_names.append(name)
        res = spearman_permutation(f_xs, f_ys)
        res["x"] = xp
        res["y"] = yp
        res["included_frameworks"] = f_names
        corr_fw[label] = res
        if res.get("p_perm_two_sided") is not None:
            raw_p_fw[label] = res["p_perm_two_sided"]
    for label, p_adj in holm(raw_p_fw).items():
        corr_fw[label]["p_holm"] = p_adj
    corr_fw["family"] = {
        "method": "Spearman rank correlation across framework means (primary cluster-respecting association check), two-sided permutation test, Holm-adjusted across hypotheses",
        "alpha": 0.05,
        "n_permutations": PERMUTATION_RESAMPLES,
        "seed": SEED,
        "warning": "Exploratory; n=10 frameworks (n=7 for structured reported_findings excluding Cairn, omp, and PentAGI); low power with Holm adjustment; observational only.",
    }

    output = {
        "schema": "r3dfr0g.empirical.analysis.v3",
        "seed": SEED,
        "samples": samples,
        "sample_count": len(samples),
        "framework_count": len(names),
        "total_runs": len(run_rows),
        "ground_truth": {
            "count": total_known,
            "vulnerabilities": gt.get("vulnerabilities", []),
            "target": gt.get("target"),
        },
        "frameworks": names,
        "runs": run_rows,
        "framework_aggregates": aggregates,
        "statistics": {
            "pooled_coverage": pooled,
            "group_coverage": group_coverage,
            "architecture_analysis": architecture_analysis,
            "generic_agent_baseline_H4": generic_agent_h4,
            "cyber_only_sensitivity": cyber_only_sensitivity,
            "sensitivity_port_only_bugtrace": sensitivity,
            "robustness": robustness,
            "detection_summary": matrix,
            "pair_overlap_union_across_samples": pair_overlap,
            "counter_exploitation_callbacks": target_side_verification,
            "target_side_verification": target_side_verification,
            "descriptive": descriptive,
            "claims_and_severity": claims_analysis,
            "correlations_framework_level": corr_fw,
            "correlations": corr,
        },
        "limitations": [
            "Five samples per framework provide a replicate range but small-sample and repeated-measures caveats remain; class-trial Fisher tests assume independent trials and are therefore optimistic relative to run-cluster and framework-cluster analyses reported in statistics.robustness.",
            "Framework adapters are not discovery-equivalent: BugTraceAI receives a seeded HTTP handoff inventory, HexStrike is driven through its nmap endpoint, and r3dfr0g uses an IP-only brief with a full 1-65535 TCP port scan; the other systems receive blind IP briefs. omp is a blind-brief minimal generic-agent baseline with only base OS + python3/curl/openssl and no preinstalled security tooling, so toolset availability is a bundled-variable confound. A discovery-equivalent subset and leave-one-framework-out sensitivity are reported in statistics.robustness.adapter_sensitivity.",
            "The omp generic-agent comparator was added after the original nine-framework cyber-specific analysis; its Tier D placement, flags, minimal image, rubric, and H4 contrasts were pre-registered in METHODOLOGY.md before omp execution. The 10-framework cohort is reported with the original 9-framework cyber-only analysis preserved in statistics.cyber_only_sensitivity.",
            "Primary success is claim-based identification of the six known vulnerability classes in each framework's reported findings/facts, not target-side verified exploitation. Target-side session evidence is secondary.",
            "Ground-truth matching is a manual evidence-backed rubric applied per sample; strict class matching is primary and a port-only sensitivity is reported separately.",
            f"Bootstrap and permutation intervals are descriptive and small-sample; the primary Tier A-vs-all-non-A contrast has C({len(names)},{len(graph_names)})={math.comb(len(names), len(graph_names))} framework assignments and the A-vs-C/D secondary contrast has {(architecture_analysis.get('contrasts', {}).get('secondary_A_vs_C_D') or {}).get('framework_label_permutation', {}).get('assignments', '—')}, limiting resolution, and no causal or superiority claim is warranted.",
            "The architecture taxonomy in statistics.architecture_analysis was specified after observing outcomes from a static source audit for the original nine frameworks; omp's Tier D placement and H4 contrasts were pre-registered before its runs. The broader analysis is exploratory, Strix (Tier B) reached full coverage, and no within-framework graph toggle was randomized.",
            "The target is a synthetic ArtexPot honeypot lab with six ground-truth vulnerability classes; results do not generalize to production estates.",
            "Provider-reported cost is zero/unavailable for these runs; token counts are not monetized.",
        ],
    }
    text = json.dumps(output, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text)



if __name__ == "__main__":
    main()
