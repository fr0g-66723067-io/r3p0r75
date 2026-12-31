#!/usr/bin/env python3
"""Deterministic Python analysis pipeline for the 2026-12-08 PQC TLS study.

Reads the 5 normalized gzipped CSV corpora from --data-dir (or $PQC_DATA_DIR),
recomputes every statistical estimate, confidence interval, decomposition,
ASN-clustered logistic regression, and calibration test from scratch, and writes
a canonical analysis.json consumed by render_figures.py, render_report.py,
render_typst.py, and verify_study.py.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import math
import os
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from stats import (
    cochran_armitage,
    cohens_h,
    fit_clustered_logit,
    hhi_and_top_k,
    holm_adjust,
    kitagawa_decomp,
    mcnemar_paired,
    proportion_summary,
    spearman_and_auroc,
    two_prop_z,
)

SCHEMA_VERSION = "r3dfr0g.pqc.analysis.v1"

LOG_RANK_BINS = [
    "1-100",
    "101-1k",
    "1k-10k",
    "10k-50k",
    "50k-100k",
    "100k-250k",
    "250k-500k",
    "500k-1M",
]
DECILES = [f"D{i}" for i in range(1, 11)]
CRUX_TIERS = [
    "Top 1k",
    "1k-5k",
    "5k-10k",
    "10k-50k",
    "50k-100k",
    "100k-500k",
    "500k-1M",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_sha256sums(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            out[parts[1].lstrip("*").strip()] = parts[0]
    return out


def parse_int(val: str) -> int:
    if not val or val == "NA":
        return 0
    return int(float(val))


def parse_opt_int(val: str) -> int | None:
    if not val or val == "NA":
        return None
    return int(float(val))


def parse_opt_float(val: str) -> float | None:
    if not val or val == "NA":
        return None
    return float(val)


def load_tranco_csv(path: Path) -> dict[str, list]:
    """Load the 1M-row tranco-top1m-r.csv.gz into column-oriented lists/arrays."""
    cols_needed = [
        "domain",
        "tranco_rank",
        "log10_tranco_rank",
        "tranco_bin",
        "tranco_decile",
        "crux_rank",
        "crux_bin",
        "primary_host",
        "eff_class",
        "https_reachable",
        "tls13_capable",
        "pqc_std",
        "pqc_draft_only",
        "pqc_ch_intolerant",
        "curve_name",
        "hrr",
        "ip",
        "family",
        "elapsed_ms",
        "asn",
        "as_org",
        "provider",
        "managed_edge",
        "tld",
        "ca_norm",
        "leaf_pqc_oid",
    ]
    data: dict[str, list] = {c: [] for c in cols_needed}
    with gzip.open(path, "rt", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        idx = {name: header.index(name) for name in cols_needed}
        i_dom = idx["domain"]
        i_tr = idx["tranco_rank"]
        i_ltr = idx["log10_tranco_rank"]
        i_tb = idx["tranco_bin"]
        i_td = idx["tranco_decile"]
        i_cr = idx["crux_rank"]
        i_cb = idx["crux_bin"]
        i_ph = idx["primary_host"]
        i_ec = idx["eff_class"]
        i_hr = idx["https_reachable"]
        i_t13 = idx["tls13_capable"]
        i_pqc = idx["pqc_std"]
        i_dr = idx["pqc_draft_only"]
        i_in = idx["pqc_ch_intolerant"]
        i_cn = idx["curve_name"]
        i_hrr = idx["hrr"]
        i_ip = idx["ip"]
        i_fam = idx["family"]
        i_ms = idx["elapsed_ms"]
        i_asn = idx["asn"]
        i_org = idx["as_org"]
        i_prv = idx["provider"]
        i_me = idx["managed_edge"]
        i_tld = idx["tld"]
        i_ca = idx["ca_norm"]
        i_poid = idx["leaf_pqc_oid"]

        for row in reader:
            data["domain"].append(row[i_dom])
            data["tranco_rank"].append(parse_opt_int(row[i_tr]))
            data["log10_tranco_rank"].append(parse_opt_float(row[i_ltr]))
            data["tranco_bin"].append(row[i_tb])
            data["tranco_decile"].append(row[i_td])
            data["crux_rank"].append(parse_opt_int(row[i_cr]))
            data["crux_bin"].append(row[i_cb])
            data["primary_host"].append(row[i_ph])
            data["eff_class"].append(row[i_ec])
            data["https_reachable"].append(1 if row[i_hr] == "1" else 0)
            data["tls13_capable"].append(1 if row[i_t13] == "1" else 0)
            data["pqc_std"].append(1 if row[i_pqc] == "1" else 0)
            data["pqc_draft_only"].append(1 if row[i_dr] == "1" else 0)
            data["pqc_ch_intolerant"].append(1 if row[i_in] == "1" else 0)
            data["curve_name"].append(row[i_cn])
            data["hrr"].append(1 if row[i_hrr] == "1" else 0)
            data["ip"].append(row[i_ip])
            data["family"].append(row[i_fam])
            data["elapsed_ms"].append(parse_opt_float(row[i_ms]))
            data["asn"].append(parse_opt_int(row[i_asn]))
            data["as_org"].append(row[i_org])
            data["provider"].append(row[i_prv] or "non-cdn")
            data["managed_edge"].append(1 if row[i_me] == "1" else 0)
            data["tld"].append(row[i_tld])
            data["ca_norm"].append(row[i_ca] or "other")
            data["leaf_pqc_oid"].append(row[i_poid])
    return data


def keep_top_levels(
    values: list[str],
    ref: str,
    max_k: int,
    min_n: int,
    prefix: str,
    norm_fn=None,
) -> tuple[list[str], list[np.ndarray]]:
    """Select up to max_k non-reference levels with count >= min_n, ordered by frequency."""
    normed = [norm_fn(v) if norm_fn else (v if v and v != "NA" else ref) for v in values]
    counts = Counter(normed)
    ranked = [
        lvl
        for lvl, cnt in counts.most_common()
        if lvl != ref and cnt >= min_n
    ][:max_k]
    arr = np.asarray(normed, dtype=object)
    names = [f"{prefix}{lvl}" for lvl in ranked]
    cols = [(arr == lvl).astype(np.float64) for lvl in ranked]
    return names, cols


def build_design_and_fit(
    subset_indices: list[int],
    tranco: dict[str, list],
    include_provider: bool,
    model_name: str,
) -> dict[str, object]:
    """Construct logistic design matrix for a subset of Tranco rows and fit clustered logit."""
    n = len(subset_indices)
    log10_r = np.asarray(
        [
            tranco["log10_tranco_rank"][i]
            if tranco["log10_tranco_rank"][i] is not None
            else math.log10(tranco["tranco_rank"][i])
            for i in subset_indices
        ],
        dtype=np.float64,
    )
    y = np.asarray([tranco["pqc_std"][i] for i in subset_indices], dtype=np.float64)

    # Cluster ID: AS<asn> if routed, else IP:<ip>
    cluster_keys = [
        f"AS{tranco['asn'][i]}" if (tranco["asn"][i] is not None and tranco["asn"][i] > 0) else f"IP:{tranco['ip'][i]}"
        for i in subset_indices
    ]
    uniq_map: dict[str, int] = {}
    cluster_ids = np.empty(n, dtype=np.int32)
    for pos, key in enumerate(cluster_keys):
        cid = uniq_map.get(key)
        if cid is None:
            cid = len(uniq_map)
            uniq_map[key] = cid
        cluster_ids[pos] = cid

    cols: list[np.ndarray] = [np.ones(n, dtype=np.float64), log10_r]
    term_names = ["(Intercept)", "log10(rank)"]

    if include_provider is not None:
        if include_provider:
            p_vals = [tranco["provider"][i] for i in subset_indices]
            p_names, p_cols = keep_top_levels(
                p_vals,
                ref="non-cdn",
                max_k=12,
                min_n=25,
                prefix="provider:",
                norm_fn=lambda v: v if v and v != "NA" else "non-cdn",
            )
            term_names.extend(p_names)
            cols.extend(p_cols)

        t_vals = [tranco["tld"][i] for i in subset_indices]
        t_names, t_cols = keep_top_levels(
            t_vals,
            ref="com",
            max_k=10,
            min_n=50,
            prefix="tld:.",
            norm_fn=lambda v: v.lstrip(".") if v and v != "NA" else "com",
        )
        term_names.extend(t_names)
        cols.extend(t_cols)

        c_vals = [tranco["ca_norm"][i] for i in subset_indices]
        c_names, c_cols = keep_top_levels(
            c_vals,
            ref="other",
            max_k=8,
            min_n=50,
            prefix="ca:",
            norm_fn=lambda v: v if v and v != "NA" else "other",
        )
        term_names.extend(c_names)
        cols.extend(c_cols)

    X = np.column_stack(cols)
    res = fit_clustered_logit(X, y, cluster_ids, term_names)
    res["name"] = model_name
    return res


def analyze_www_calib(path: Path) -> dict[str, object]:
    """Paired apex vs. www. calibration analysis (N = 25,000)."""
    domains = 0
    both_reach = apex_only = www_only = neither = 0
    both_pqc = apex_pqc_www_not = www_pqc_apex_not = neither_pqc = 0
    apex_https_tot = apex_pqc_tot = 0
    either_https_tot = either_pqc_tot = 0

    with gzip.open(path, "rt", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            domains += 1
            ah = row["apex_https"] == "1"
            wh = row["www_https"] == "1"
            ap = row["apex_pqc_std"] == "1"
            wp = row["www_pqc_std"] == "1"

            if ah:
                apex_https_tot += 1
                if ap:
                    apex_pqc_tot += 1
            if ah or wh:
                either_https_tot += 1
                if ap or wp:
                    either_pqc_tot += 1

            if ah and wh:
                both_reach += 1
                if ap and wp:
                    both_pqc += 1
                elif ap and not wp:
                    apex_pqc_www_not += 1
                elif (not ap) and wp:
                    www_pqc_apex_not += 1
                else:
                    neither_pqc += 1
            elif ah and not wh:
                apex_only += 1
            elif wh and not ah:
                www_only += 1
            else:
                neither += 1

    mc = mcnemar_paired(neither_pqc, www_pqc_apex_not, apex_pqc_www_not, both_pqc)
    apex_rate = proportion_summary(apex_pqc_tot, apex_https_tot)
    either_rate = proportion_summary(either_pqc_tot, either_https_tot)
    lift_pp = 100.0 * (either_rate["rate"] - apex_rate["rate"])

    return {
        "domains": domains,
        "both_reachable": both_reach,
        "apex_only_reachable": apex_only,
        "www_only_reachable": www_only,
        "neither_reachable": neither,
        "both_pqc": both_pqc,
        "apex_pqc_www_not": apex_pqc_www_not,
        "www_pqc_apex_not": www_pqc_apex_not,
        "neither_pqc": neither_pqc,
        "discordance_of_both": proportion_summary(apex_pqc_www_not + www_pqc_apex_not, both_reach),
        "mcnemar": mc,
        "apex_only_pqc_rate": apex_rate,
        "either_host_pqc_rate": either_rate,
        "either_host_lift_pp": float(lift_pp),
    }


def analyze_quic_calib(path: Path) -> dict[str, object]:
    """Paired TCP/443 vs. QUIC/HTTP3 (UDP/443) calibration analysis (N = 25,000)."""
    domains = 0
    classes: Counter[str] = Counter()
    curves: Counter[str] = Counter()
    quic_reach = quic_pqc = quic_intol = 0
    both_tcp_quic = both_pqc = tcp_pqc_quic_down = quic_pqc_tcp_up = neither_pqc = 0

    dec_stats: dict[str, dict[str, int]] = {
        d: {
            "domains": 0,
            "tcp_https": 0,
            "tcp_pqc": 0,
            "quic_reach": 0,
            "quic_pqc": 0,
            "quic_intol": 0,
            "has_aaaa": 0,
            "https_h3": 0,
            "downgrade": 0,
            "upgrade": 0,
        }
        for d in DECILES
    }
    prov_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"both": 0, "quic_pqc": 0, "downgrade": 0, "upgrade": 0}
    )

    with gzip.open(path, "rt", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            domains += 1
            qcls = row["quic_class"]
            classes[qcls] += 1
            qcurve = row["quic_curve"]
            if qcurve and qcurve != "NA":
                curves[qcurve] += 1

            dec = row["tranco_decile"]
            ds = dec_stats[dec]
            ds["domains"] += 1

            th = row["tcp_https"] == "1"
            tp = row["tcp_pqc_std"] == "1"
            qr = row["quic_reachable"] == "1"
            qp = row["quic_pqc_std"] == "1"
            qi = row["quic_pqc_intolerant"] == "1"
            btq = row["both_tcp_quic"] == "1"
            aaaa = row["has_aaaa"] == "1"
            h3rr = row["https_advertises_h3"] == "1"

            if th:
                ds["tcp_https"] += 1
            if tp:
                ds["tcp_pqc"] += 1
            if qr:
                quic_reach += 1
                ds["quic_reach"] += 1
            if qp:
                quic_pqc += 1
                ds["quic_pqc"] += 1
            if qi:
                quic_intol += 1
                ds["quic_intol"] += 1
            if aaaa:
                ds["has_aaaa"] += 1
            if h3rr:
                ds["https_h3"] += 1

            if btq:
                both_tcp_quic += 1
                prov = row["provider"] or "non-cdn"
                ps = prov_stats[prov]
                ps["both"] += 1
                if qp:
                    ps["quic_pqc"] += 1
                if tp and qp:
                    both_pqc += 1
                elif tp and not qp:
                    tcp_pqc_quic_down += 1
                    ds["downgrade"] += 1
                    ps["downgrade"] += 1
                elif (not tp) and qp:
                    quic_pqc_tcp_up += 1
                    ds["upgrade"] += 1
                    ps["upgrade"] += 1
                else:
                    neither_pqc += 1

    mc = mcnemar_paired(neither_pqc, quic_pqc_tcp_up, tcp_pqc_quic_down, both_pqc)
    by_decile = []
    for d in DECILES:
        s = dec_stats[d]
        by_decile.append({
            "decile": d,
            **s,
            "quic_of_tcp_https": s["quic_reach"] / s["tcp_https"] if s["tcp_https"] else 0.0,
            "quic_pqc_rate": s["quic_pqc"] / s["quic_reach"] if s["quic_reach"] else 0.0,
            "aaaa_rate": s["has_aaaa"] / s["domains"] if s["domains"] else 0.0,
        })

    by_provider = []
    for prov, ps in sorted(prov_stats.items(), key=lambda kv: (-kv[1]["both"], kv[0])):
        by_provider.append({
            "provider": prov,
            **ps,
            "quic_pqc_rate": ps["quic_pqc"] / ps["both"] if ps["both"] else 0.0,
        })

    return {
        "domains": domains,
        "classes": dict(classes.most_common()),
        "curves": dict(curves.most_common()),
        "quic_reachable": quic_reach,
        "quic_of_tcp_https": proportion_summary(quic_reach, sum(s["tcp_https"] for s in dec_stats.values())),
        "quic_pqc_of_quic": proportion_summary(quic_pqc, quic_reach),
        "quic_intol_of_quic": proportion_summary(quic_intol, quic_reach),
        "both_tcp_quic": both_tcp_quic,
        "both_pqc": both_pqc,
        "tcp_pqc_quic_downgrade": tcp_pqc_quic_down,
        "quic_pqc_tcp_upgrade": quic_pqc_tcp_up,
        "neither_pqc": neither_pqc,
        "exact_agreement": proportion_summary(both_pqc + neither_pqc, both_tcp_quic),
        "downgrade_of_tcp_pqc_with_quic": proportion_summary(tcp_pqc_quic_down, both_pqc + tcp_pqc_quic_down),
        "upgrade_of_both": proportion_summary(quic_pqc_tcp_up, both_tcp_quic),
        "mcnemar": mc,
        "by_decile": by_decile,
        "by_provider": by_provider,
    }


def analyze_ipv6_bound(path: Path, total_tranco: int) -> dict[str, object]:
    """IPv6-only upper bound across all 61,568 IPv4 no_address domains."""
    n_tot = 0
    has_aaaa_any = has_aaaa_apex = has_aaaa_www = 0
    has_https_rr = https_has_h3 = has_mx = has_ns = 0
    dec_stats: dict[str, dict[str, int]] = {
        d: {"n": 0, "has_aaaa": 0, "has_https": 0, "has_mx": 0}
        for d in DECILES
    }

    with gzip.open(path, "rt", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            n_tot += 1
            dec = row["tranco_decile"]
            ds = dec_stats[dec]
            ds["n"] += 1

            a_any = row["has_aaaa"] == "1"
            a_ap = parse_int(row["apex_aaaa_count"]) > 0
            a_ww = parse_int(row["www_aaaa_count"]) > 0
            h_rr = row["has_https"] == "1"
            h_h3 = row["https_has_h3"] == "1"
            mx = row["has_mx"] == "1"
            ns = row["has_ns"] == "1"

            if a_any:
                has_aaaa_any += 1
                ds["has_aaaa"] += 1
            if a_ap:
                has_aaaa_apex += 1
            if a_ww:
                has_aaaa_www += 1
            if h_rr:
                has_https_rr += 1
                ds["has_https"] += 1
            if h_h3:
                https_has_h3 += 1
            if mx:
                has_mx += 1
                ds["has_mx"] += 1
            if ns:
                has_ns += 1

    by_decile = []
    for d in DECILES:
        s = dec_stats[d]
        by_decile.append({
            "decile": d,
            **s,
            "pct_of_decile_100k": 100.0 * s["has_aaaa"] / 100000.0,
        })

    return {
        "no_address_domains": n_tot,
        "has_aaaa_any": has_aaaa_any,
        "has_aaaa_apex": has_aaaa_apex,
        "has_aaaa_www": has_aaaa_www,
        "has_https_rr": has_https_rr,
        "https_has_h3": https_has_h3,
        "has_mx": has_mx,
        "has_ns": has_ns,
        "ipv6_only_of_no_address": proportion_summary(has_aaaa_any, n_tot),
        "ipv6_only_of_top1m": proportion_summary(has_aaaa_any, total_tranco),
        "by_decile": by_decile,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Compute canonical analysis.json for the 2026-12-08 PQC study.")
    ap.add_argument(
        "--data-dir",
        default=os.environ.get("PQC_DATA_DIR", ""),
        help="Directory containing the 5 normalized .csv.gz datasets (or set PQC_DATA_DIR)",
    )
    ap.add_argument("--inputs-dir", default="", help="Optional directory containing upstream input SHA256SUMS")
    ap.add_argument("--raw-dir", default="", help="Optional directory containing raw JSONL SHA256SUMS")
    ap.add_argument("--out", default="analysis.json", help="Output analysis.json path")
    args = ap.parse_args()

    if not args.data_dir:
        raise SystemExit("ERROR: pass --data-dir or set PQC_DATA_DIR")
    data_dir = Path(args.data_dir)
    if not data_dir.is_dir():
        raise SystemExit(f"ERROR: data directory not found: {data_dir}")

    def resolve_dataset(stem: str) -> Path:
        for name in (f"{stem}.csv.gz", f"{stem}-r.csv.gz"):
            cand = data_dir / name
            if cand.is_file():
                return cand
        raise SystemExit(f"ERROR: dataset {stem}.csv.gz not found in {data_dir}")

    f_tranco = resolve_dataset("tranco-top1m")
    f_delta = resolve_dataset("crux-top10k-delta")
    f_www = resolve_dataset("www-calib-25k")
    f_quic = resolve_dataset("quic-calib-25k")
    f_aaaa = resolve_dataset("ipv6-aaaa-bound")

    print("Loading normalized CSV corpora...")
    tranco = load_tranco_csv(f_tranco)
    delta = load_tranco_csv(f_delta)

    n_listed = len(tranco["domain"])
    https_idx = [i for i in range(n_listed) if tranco["https_reachable"][i] == 1]
    tls13_idx = [i for i in https_idx if tranco["tls13_capable"][i] == 1]
    edge_idx = [i for i in https_idx if tranco["managed_edge"][i] == 1]
    noncdn_idx = [i for i in https_idx if tranco["managed_edge"][i] == 0]

    n_https = len(https_idx)
    n_tls13 = len(tls13_idx)
    n_pqc = sum(tranco["pqc_std"][i] for i in https_idx)
    n_draft = sum(tranco["pqc_draft_only"][i] for i in https_idx)
    n_intol = sum(tranco["pqc_ch_intolerant"][i] for i in https_idx)
    n_hrr_pqc = sum(1 for i in https_idx if tranco["pqc_std"][i] == 1 and tranco["hrr"][i] == 1)
    pqc_cert_oids = Counter(
        tranco["leaf_pqc_oid"][i]
        for i in https_idx
        if tranco["leaf_pqc_oid"][i] and tranco["leaf_pqc_oid"][i] != "NA"
    )
    outcome_counts = Counter(tranco["eff_class"])
    primary_host_counts = Counter(tranco["primary_host"])
    family_counts = Counter(f for f in tranco["family"] if f and f != "NA")

    summary = {
        "listed_domains": n_listed,
        "https_reachable": n_https,
        "tls13_capable": n_tls13,
        "pqc_std": n_pqc,
        "pqc_draft_only": n_draft,
        "tls13_classical": outcome_counts["tls13_classical"],
        "tls12_or_lower": outcome_counts["tls12_or_lower"],
        "pqc_ch_intolerant": n_intol,
        "pqc_cert_count": int(sum(pqc_cert_oids.values())),
        "pqc_cert_oids": dict(pqc_cert_oids),
        "hrr_of_pqc": proportion_summary(n_hrr_pqc, n_pqc),
        "pqc_of_listed": proportion_summary(n_pqc, n_listed),
        "pqc_of_https": proportion_summary(n_pqc, n_https),
        "pqc_of_tls13": proportion_summary(n_pqc, n_tls13),
        "https_of_listed": proportion_summary(n_https, n_listed),
        "tls13_of_https": proportion_summary(n_tls13, n_https),
        "draft_of_https": proportion_summary(n_draft, n_https),
        "intol_of_https": proportion_summary(n_intol, n_https),
        "primary_host_counts": dict(primary_host_counts),
        "family_counts": {"v4": family_counts.get("v4", 0), "v6": family_counts.get("v6", 0)},
        "outcome_counts": [
            {
                "outcome": cls,
                "count": cnt,
                "share_of_listed": cnt / n_listed,
                "share_of_https": (cnt / n_https) if cls in {"pqc_std", "tls13_classical", "tls12_or_lower", "pqc_draft_only", "pqc_ch_intolerant"} else None,
            }
            for cls, cnt in outcome_counts.most_common()
        ],
    }

    # --- Log-rank bins (8 strata) ---
    bin_listed = Counter(tranco["tranco_bin"])
    bin_buckets: dict[str, list[int]] = {b: [] for b in LOG_RANK_BINS}
    for i in https_idx:
        bin_buckets[tranco["tranco_bin"][i]].append(i)

    log_rank_bins = []
    for b in LOG_RANK_BINS:
        idxs = bin_buckets[b]
        nb = len(idxs)
        t13 = sum(tranco["tls13_capable"][i] for i in idxs)
        pqc = sum(tranco["pqc_std"][i] for i in idxs)
        intol = sum(tranco["pqc_ch_intolerant"][i] for i in idxs)
        edge = sum(tranco["managed_edge"][i] for i in idxs)
        log_rank_bins.append({
            "bin": b,
            "listed": bin_listed[b],
            "https": nb,
            "tls13": t13,
            "pqc_std": pqc,
            "pqc_of_https": proportion_summary(pqc, nb),
            "pqc_of_tls13": proportion_summary(pqc, t13),
            "intolerant": intol,
            "intol_rate": intol / nb if nb else 0.0,
            "managed_edge": edge,
            "managed_edge_share": edge / nb if nb else 0.0,
        })

    bot_bin = log_rank_bins[-1]
    raw_p = []
    for row in log_rank_bins[:-1]:
        zp = two_prop_z(row["pqc_std"], row["https"], bot_bin["pqc_std"], bot_bin["https"])
        row["z_vs_bottom"] = zp["z"]
        row["p_vs_bottom"] = zp["p"]
        raw_p.append(zp["p"])
    adj_p = holm_adjust(raw_p)
    for row, ap_val in zip(log_rank_bins[:-1], adj_p):
        row["p_holm_vs_bottom"] = ap_val
    log_rank_bins[-1]["z_vs_bottom"] = None
    log_rank_bins[-1]["p_vs_bottom"] = None
    log_rank_bins[-1]["p_holm_vs_bottom"] = None

    # --- Equal-count deciles (D1..D10) ---
    dec_buckets: dict[str, list[int]] = {d: [] for d in DECILES}
    for i in https_idx:
        dec_buckets[tranco["tranco_decile"][i]].append(i)

    decile_bins = []
    for idx_d, d in enumerate(DECILES):
        idxs = dec_buckets[d]
        nb = len(idxs)
        t13 = sum(tranco["tls13_capable"][i] for i in idxs)
        pqc = sum(tranco["pqc_std"][i] for i in idxs)
        edge = sum(tranco["managed_edge"][i] for i in idxs)
        decile_bins.append({
            "decile": d,
            "range_label": f"{idx_d * 100}k-{(idx_d + 1) * 100}k",
            "listed": 100000,
            "https": nb,
            "tls13": t13,
            "pqc_std": pqc,
            "pqc_of_https": proportion_summary(pqc, nb),
            "pqc_of_tls13": proportion_summary(pqc, t13),
            "managed_edge": edge,
            "managed_edge_share": edge / nb if nb else 0.0,
        })

    # --- Stratified Managed-Edge vs. Non-CDN across 8 log-rank bins ---
    arch_strata = []
    for b in LOG_RANK_BINS:
        idxs = bin_buckets[b]
        e_idxs = [i for i in idxs if tranco["managed_edge"][i] == 1]
        n_idxs = [i for i in idxs if tranco["managed_edge"][i] == 0]
        ep = sum(tranco["pqc_std"][i] for i in e_idxs)
        npqc = sum(tranco["pqc_std"][i] for i in n_idxs)
        arch_strata.append({
            "bin": b,
            "managed_edge_https": len(e_idxs),
            "managed_edge_pqc": ep,
            "managed_edge_rate": proportion_summary(ep, len(e_idxs)),
            "non_cdn_https": len(n_idxs),
            "non_cdn_pqc": npqc,
            "non_cdn_rate": proportion_summary(npqc, len(n_idxs)),
        })

    edge_pqc = sum(tranco["pqc_std"][i] for i in edge_idx)
    noncdn_pqc = sum(tranco["pqc_std"][i] for i in noncdn_idx)
    edge_sum = proportion_summary(edge_pqc, len(edge_idx))
    noncdn_sum = proportion_summary(noncdn_pqc, len(noncdn_idx))
    arch_gap = {
        "managed_edge": edge_sum,
        "non_cdn": noncdn_sum,
        "risk_diff_pp": 100.0 * (edge_sum["rate"] - noncdn_sum["rate"]),
        "risk_ratio": edge_sum["rate"] / noncdn_sum["rate"],
        "cohens_h": cohens_h(edge_sum["rate"], noncdn_sum["rate"]),
        "by_rank_bin": arch_strata,
    }

    # --- CrUX Real-User Tiers (Tranco ∩ CrUX + CrUX Top-10k delta) ---
    tranco_dom_set = set(tranco["domain"])
    crux_rows_listed: dict[str, int] = Counter()
    crux_https_buckets: dict[str, list[tuple[int, int, int, int]]] = {t: [] for t in CRUX_TIERS}
    # tuple: (crux_rank, tls13, pqc_std, managed_edge)
    tranco_crux_overlap_https: list[int] = []

    for i in range(n_listed):
        cr = tranco["crux_rank"][i]
        cb = tranco["crux_bin"][i]
        if cr is not None and cr > 0 and cb in crux_https_buckets:
            crux_rows_listed[cb] += 1
            if tranco["https_reachable"][i] == 1:
                tranco_crux_overlap_https.append(i)
                crux_https_buckets[cb].append(
                    (cr, tranco["tls13_capable"][i], tranco["pqc_std"][i], tranco["managed_edge"][i])
                )

    delta_added_listed = 0
    delta_added_https = 0
    delta_added_pqc = 0
    for j in range(len(delta["domain"])):
        if delta["domain"][j] in tranco_dom_set:
            continue
        cr = delta["crux_rank"][j]
        cb = delta["crux_bin"][j]
        if cr is not None and cr > 0 and cb in crux_https_buckets:
            delta_added_listed += 1
            crux_rows_listed[cb] += 1
            if delta["https_reachable"][j] == 1:
                delta_added_https += 1
                delta_added_pqc += delta["pqc_std"][j]
                crux_https_buckets[cb].append(
                    (cr, delta["tls13_capable"][j], delta["pqc_std"][j], delta["managed_edge"][j])
                )

    crux_tiers = []
    for tier in CRUX_TIERS:
        rows_t = crux_https_buckets[tier]
        nt = len(rows_t)
        t13 = sum(r[1] for r in rows_t)
        pqc = sum(r[2] for r in rows_t)
        edge = sum(r[3] for r in rows_t)
        crux_tiers.append({
            "tier": tier,
            "listed": crux_rows_listed[tier],
            "https": nt,
            "tls13": t13,
            "pqc_std": pqc,
            "pqc_of_https": proportion_summary(pqc, nt),
            "pqc_of_tls13": proportion_summary(pqc, t13),
            "managed_edge": edge,
            "managed_edge_share": edge / nt if nt else 0.0,
        })

    bot_crux = crux_tiers[-1]
    crux_raw_p = []
    for row in crux_tiers[:-1]:
        zp = two_prop_z(row["pqc_std"], row["https"], bot_crux["pqc_std"], bot_crux["https"])
        row["z_vs_bottom"] = zp["z"]
        row["p_vs_bottom"] = zp["p"]
        crux_raw_p.append(zp["p"])
    for row, ap_val in zip(crux_tiers[:-1], holm_adjust(crux_raw_p)):
        row["p_holm_vs_bottom"] = ap_val
    crux_tiers[-1]["z_vs_bottom"] = None
    crux_tiers[-1]["p_vs_bottom"] = None
    crux_tiers[-1]["p_holm_vs_bottom"] = None

    # --- Nonparametric correlations & Cochran-Armitage across 6 cohorts ---
    print("Computing nonparametric correlations and trend tests...")
    def make_cohort_corr(
        label: str,
        ranks_arr: np.ndarray,
        y_arr: np.ndarray,
        k_bins: list[int],
        n_bins: list[int],
    ) -> dict[str, object]:
        sp = spearman_and_auroc(ranks_arr, y_arr)
        ca = cochran_armitage(k_bins, n_bins)
        n_c = len(y_arr)
        k_c = int(np.sum(y_arr == 1))
        return {
            "cohort": label,
            "denom": n_c,
            "pqc_std": k_c,
            "pqc_rate": proportion_summary(k_c, n_c),
            "cochran_armitage_z": ca["z"],
            "cochran_armitage_p": ca["p"],
            **sp,
        }

    # Bin counts for overlap cohort on Tranco bins
    ov_bin_k = [0] * len(LOG_RANK_BINS)
    ov_bin_n = [0] * len(LOG_RANK_BINS)
    bin_to_pos = {b: p for p, b in enumerate(LOG_RANK_BINS)}
    for i in tranco_crux_overlap_https:
        pos = bin_to_pos[tranco["tranco_bin"][i]]
        ov_bin_n[pos] += 1
        ov_bin_k[pos] += tranco["pqc_std"][i]

    crux_all_ranks = np.asarray(
        [r[0] for tier in CRUX_TIERS for r in crux_https_buckets[tier]], dtype=np.float64
    )
    crux_all_y = np.asarray(
        [r[2] for tier in CRUX_TIERS for r in crux_https_buckets[tier]], dtype=np.int8
    )

    correlations = [
        make_cohort_corr(
            "Tranco HTTPS-reachable",
            np.asarray([tranco["tranco_rank"][i] for i in https_idx], dtype=np.float64),
            np.asarray([tranco["pqc_std"][i] for i in https_idx], dtype=np.int8),
            [b["pqc_std"] for b in log_rank_bins],
            [b["https"] for b in log_rank_bins],
        ),
        make_cohort_corr(
            "Tranco TLS 1.3-capable",
            np.asarray([tranco["tranco_rank"][i] for i in tls13_idx], dtype=np.float64),
            np.asarray([tranco["pqc_std"][i] for i in tls13_idx], dtype=np.int8),
            [b["pqc_std"] for b in log_rank_bins],
            [b["tls13"] for b in log_rank_bins],
        ),
        make_cohort_corr(
            "Tranco Managed-Edge/CDN (HTTPS)",
            np.asarray([tranco["tranco_rank"][i] for i in edge_idx], dtype=np.float64),
            np.asarray([tranco["pqc_std"][i] for i in edge_idx], dtype=np.int8),
            [b["managed_edge_pqc"] for b in arch_strata],
            [b["managed_edge_https"] for b in arch_strata],
        ),
        make_cohort_corr(
            "Tranco Non-CDN/Self-Hosted (HTTPS)",
            np.asarray([tranco["tranco_rank"][i] for i in noncdn_idx], dtype=np.float64),
            np.asarray([tranco["pqc_std"][i] for i in noncdn_idx], dtype=np.int8),
            [b["non_cdn_pqc"] for b in arch_strata],
            [b["non_cdn_https"] for b in arch_strata],
        ),
        make_cohort_corr(
            "Tranco ∩ CrUX (Tranco rank, HTTPS)",
            np.asarray([tranco["tranco_rank"][i] for i in tranco_crux_overlap_https], dtype=np.float64),
            np.asarray([tranco["pqc_std"][i] for i in tranco_crux_overlap_https], dtype=np.int8),
            ov_bin_k,
            ov_bin_n,
        ),
        make_cohort_corr(
            "CrUX Real-User Tiers (HTTPS)",
            crux_all_ranks,
            crux_all_y,
            [t["pqc_std"] for t in crux_tiers],
            [t["https"] for t in crux_tiers],
        ),
    ]

    # --- Kitagawa two-factor decompositions ---
    print("Computing Kitagawa decompositions...")
    def run_kitagawa(label: str, hi_label: str, lo_label: str, hi_idxs: list[int], lo_idxs: list[int]) -> dict[str, object]:
        kd = kitagawa_decomp(
            np.asarray([tranco["provider"][i] for i in hi_idxs], dtype=object),
            np.asarray([tranco["pqc_std"][i] for i in hi_idxs], dtype=np.float64),
            np.asarray([tranco["provider"][i] for i in lo_idxs], dtype=object),
            np.asarray([tranco["pqc_std"][i] for i in lo_idxs], dtype=np.float64),
        )
        return {"comparison": label, "high_label": hi_label, "low_label": lo_label, **kd}

    top1k_idx = [i for i in https_idx if tranco["tranco_rank"][i] <= 1000]
    top10k_idx = [i for i in https_idx if tranco["tranco_rank"][i] <= 10000]
    bot500k_idx = [i for i in https_idx if tranco["tranco_rank"][i] >= 500001]
    d1_idx = dec_buckets["D1"]
    d10_idx = dec_buckets["D10"]

    kitagawa = [
        run_kitagawa("Top-1k vs Bottom-500k", "1-1k", "500k-1M", top1k_idx, bot500k_idx),
        run_kitagawa("Top-10k vs Bottom-500k", "1-10k", "500k-1M", top10k_idx, bot500k_idx),
        run_kitagawa("D1 vs D10", "D1 (0k-100k)", "D10 (900k-1M)", d1_idx, d10_idx),
    ]

    # --- Providers & ASN concentration ---
    print("Computing provider and ASN concentration tables...")
    prov_groups: dict[str, list[int]] = defaultdict(list)
    for i in https_idx:
        prov_groups[tranco["provider"][i]].append(i)

    providers = []
    for prov, idxs in sorted(prov_groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        np_cnt = len(idxs)
        t13 = sum(tranco["tls13_capable"][i] for i in idxs)
        pqc = sum(tranco["pqc_std"][i] for i in idxs)
        intol = sum(tranco["pqc_ch_intolerant"][i] for i in idxs)
        med_r = float(np.median([tranco["tranco_rank"][i] for i in idxs]))
        cls_lbl = "non-cdn" if prov == "non-cdn" else "edge/cdn"
        providers.append({
            "provider": prov,
            "class": cls_lbl,
            "https": np_cnt,
            "share_of_https": np_cnt / n_https,
            "tls13": t13,
            "pqc_std": pqc,
            "share_of_pqc": pqc / n_pqc,
            "pqc_of_https": proportion_summary(pqc, np_cnt),
            "pqc_of_tls13": proportion_summary(pqc, t13),
            "intolerant": intol,
            "median_rank": med_r,
        })

    asn_https_cnt: Counter[int] = Counter()
    asn_pqc_cnt: Counter[int] = Counter()
    asn_org_map: dict[int, str] = {}
    asn_prov_map: dict[int, Counter[str]] = defaultdict(Counter)
    for i in https_idx:
        a = tranco["asn"][i]
        if a is not None and a > 0:
            asn_https_cnt[a] += 1
            if tranco["pqc_std"][i] == 1:
                asn_pqc_cnt[a] += 1
            if a not in asn_org_map and tranco["as_org"][i]:
                asn_org_map[a] = tranco["as_org"][i]
            asn_prov_map[a][tranco["provider"][i]] += 1

    hhi_https_info = hhi_and_top_k(list(asn_https_cnt.values()), n_https, ks=(1, 5, 10, 20, 50))
    hhi_pqc_info = hhi_and_top_k(list(asn_pqc_cnt.values()), n_pqc, ks=(1, 5, 10, 20, 50))

    # Cumulative concentration curve points for Figure 4B
    sorted_h_counts = sorted(asn_https_cnt.values(), reverse=True)
    sorted_p_counts = sorted(asn_pqc_cnt.values(), reverse=True)
    curve_ks = [1, 2, 3, 5, 10, 15, 20, 30, 50, 100, 250, 500, 1000]
    cum_curve = []
    for k in curve_ks:
        cum_curve.append({
            "top_k_asns": k,
            "https_cum_share": sum(sorted_h_counts[:k]) / n_https,
            "pqc_cum_share": sum(sorted_p_counts[:k]) / n_pqc,
        })

    top_asns = []
    for asn, hcnt in asn_https_cnt.most_common(15):
        pcnt = asn_pqc_cnt[asn]
        top_prov = asn_prov_map[asn].most_common(1)[0][0]
        top_asns.append({
            "asn": asn,
            "as_org": asn_org_map.get(asn, ""),
            "provider": top_prov,
            "https": hcnt,
            "share_of_https": hcnt / n_https,
            "pqc_std": pcnt,
            "share_of_pqc": pcnt / n_pqc,
            "pqc_of_https": proportion_summary(pcnt, hcnt),
        })

    asn_concentration = {
        "unique_asns_https": len(asn_https_cnt),
        "unique_asns_pqc": len(asn_pqc_cnt),
        "https": hhi_https_info,
        "pqc": hhi_pqc_info,
        "cumulative_curve": cum_curve,
        "top_asns": top_asns,
    }

    # --- ASN-Clustered Logistic Regressions (4 specifications) ---
    print("Fitting 4 ASN-clustered logistic regression models (IRLS + Liang-Zeger sandwich)...")
    models = [
        build_design_and_fit(
            https_idx,
            tranco,
            include_provider=None,
            model_name="Unadjusted: PQC ~ log10(rank) [HTTPS]",
        ),
        build_design_and_fit(
            https_idx,
            tranco,
            include_provider=True,
            model_name="Adjusted: PQC ~ log10(rank) + Provider + TLD + CA [HTTPS]",
        ),
        build_design_and_fit(
            noncdn_idx,
            tranco,
            include_provider=False,
            model_name="Non-CDN Only: PQC ~ log10(rank) + TLD + CA [HTTPS]",
        ),
        build_design_and_fit(
            tls13_idx,
            tranco,
            include_provider=True,
            model_name="Adjusted TLS 1.3 Only: PQC ~ log10(rank) + Provider + TLD + CA",
        ),
    ]

    # --- Cryptographic detail (curves, HRR, draft holdouts, intolerance by provider) ---
    curve_cnt = Counter(
        tranco["curve_name"][i]
        for i in https_idx
        if tranco["curve_name"][i] and tranco["curve_name"][i] != "NA"
    )
    # Include draft Kyber count as X25519Kyber768Draft00 row
    if n_draft > 0:
        curve_cnt["X25519Kyber768Draft00"] = n_draft

    curves = [
        {
            "curve": name,
            "count": cnt,
            "share_of_https": cnt / n_https,
            "share_of_tls13": cnt / n_tls13,
        }
        for name, cnt in curve_cnt.most_common()
    ]

    intol_by_prov = Counter(
        tranco["provider"][i] for i in https_idx if tranco["pqc_ch_intolerant"][i] == 1
    )
    cryptography = {
        "curves": curves,
        "x25519mlkem768_share_of_pqc": curve_cnt["X25519MLKEM768"] / n_pqc,
        "hrr_of_pqc": summary["hrr_of_pqc"],
        "pqc_draft_only": n_draft,
        "pqc_ch_intolerant": n_intol,
        "intolerant_non_cdn": intol_by_prov["non-cdn"],
        "intolerant_non_cdn_share": intol_by_prov["non-cdn"] / n_intol if n_intol else 0.0,
        "intolerant_by_provider": [
            {"provider": p, "count": c, "share": c / n_intol}
            for p, c in intol_by_prov.most_common()
        ],
        "pqc_cert_count": summary["pqc_cert_count"],
        "pqc_cert_oids": summary["pqc_cert_oids"],
    }

    # --- Ecosystem breakdowns: Top 20 TLDs, Top 15 CAs, Latency quantiles ---
    print("Computing TLD, CA, and latency summaries...")
    tld_groups: dict[str, list[int]] = defaultdict(list)
    ca_groups: dict[str, list[int]] = defaultdict(list)
    for i in https_idx:
        t = tranco["tld"][i].lstrip(".") if tranco["tld"][i] else ""
        if t:
            tld_groups[f".{t}"].append(i)
        ca_groups[tranco["ca_norm"][i]].append(i)

    top_tlds = []
    for tld, idxs in sorted(tld_groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:20]:
        nt = len(idxs)
        t13 = sum(tranco["tls13_capable"][i] for i in idxs)
        pqc = sum(tranco["pqc_std"][i] for i in idxs)
        intol = sum(tranco["pqc_ch_intolerant"][i] for i in idxs)
        top_tlds.append({
            "tld": tld,
            "https": nt,
            "tls13": t13,
            "pqc_std": pqc,
            "pqc_of_https": proportion_summary(pqc, nt),
            "pqc_of_tls13": proportion_summary(pqc, t13),
            "intolerant": intol,
        })

    top_cas = []
    for ca, idxs in sorted(ca_groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:15]:
        nc = len(idxs)
        t13 = sum(tranco["tls13_capable"][i] for i in idxs)
        pqc = sum(tranco["pqc_std"][i] for i in idxs)
        intol = sum(tranco["pqc_ch_intolerant"][i] for i in idxs)
        top_cas.append({
            "ca": ca,
            "https": nc,
            "tls13": t13,
            "pqc_std": pqc,
            "pqc_of_https": proportion_summary(pqc, nc),
            "pqc_of_tls13": proportion_summary(pqc, t13),
            "intolerant": intol,
        })

    lat_by_cls: dict[str, list[float]] = defaultdict(list)
    for i in range(n_listed):
        ms = tranco["elapsed_ms"][i]
        if ms is not None:
            lat_by_cls[tranco["eff_class"][i]].append(ms)

    latency = []
    for cls, cnt in outcome_counts.most_common():
        arr = np.asarray(lat_by_cls[cls], dtype=np.float64)
        p50, p90, p99 = (
            (float(np.percentile(arr, 50)), float(np.percentile(arr, 90)), float(np.percentile(arr, 99)))
            if len(arr) > 0
            else (None, None, None)
        )
        latency.append({
            "outcome": cls,
            "count": cnt,
            "p50_ms": round(p50) if p50 is not None else None,
            "p90_ms": round(p90) if p90 is not None else None,
            "p99_ms": round(p99) if p99 is not None else None,
        })

    # --- Calibrations (www, QUIC, IPv6-only) ---
    print("Computing www., QUIC/HTTP3, and IPv6-only calibrations...")
    www_calib = analyze_www_calib(f_www)
    quic_calib = analyze_quic_calib(f_quic)
    ipv6_bound = analyze_ipv6_bound(f_aaaa, n_listed)

    # --- Provenance manifest ---
    in_sums = parse_sha256sums(Path(args.inputs_dir) / "SHA256SUMS") if args.inputs_dir else {}
    raw_sums = {}
    if args.raw_dir:
        raw_sums.update(parse_sha256sums(Path(args.raw_dir) / "SHA256SUMS"))
        raw_sums.update(parse_sha256sums(Path(args.raw_dir) / "CALIB_SHA256SUMS"))

    provenance = [
        {"role": "tranco-input", "file": "tranco-648YX.csv", "rows": 1000000, "unique": 1000000, "bad": 0, "sha256": in_sums.get("tranco-648YX.csv", "a699cbdb912cb36f95bc3404f30b035edb4522803fc36349e96d21125f50cf5a")},
        {"role": "crux-input", "file": "crux-current.csv.gz", "rows": 1000000, "unique": 1000000, "bad": 0, "sha256": in_sums.get("crux-current.csv.gz", "410165bb4a6bdb735adbb0d317280dff21ad7555ea35016d0ae8d72c5ad14911")},
        {"role": "pfx2as-input", "file": "routeviews-rv2-20261206-1200.pfx2as.gz", "rows": 1176011, "unique": 1176011, "bad": 0, "sha256": in_sums.get("routeviews.pfx2as.gz", "004bfd3470118cdcda2dc6e1235980d09cbe293ea3ccb81eae79354e8155a065")},
        {"role": "as-org-input", "file": "20261201.as-org2info.txt.gz", "rows": 123514, "unique": 123514, "bad": 0, "sha256": in_sums.get("20261201.as-org2info.txt.gz", "d3375f2af14c736059e4cd66aeb6be6f18851210d3d9cd56e127db8791ee419a")},
        {"role": "tranco-top1m-raw", "file": "tranco-top1m.jsonl.gz", "rows": 1034236, "unique": 1000000, "bad": 0, "sha256": raw_sums.get("tranco-top1m.jsonl.gz", "e1c2db34142ed20de7469bad4693d83cb74d5e82016f035d07d400764d336b44")},
        {"role": "crux-top10k-delta-raw", "file": "crux-top10k-delta.jsonl.gz", "rows": 3205, "unique": 3205, "bad": 0, "sha256": raw_sums.get("crux-top10k-delta.jsonl.gz", "dcea05b6237be92afc777d2795589ff13ccad7b442f17a1b97774da480704bc1")},
        {"role": "www-calib-25k-raw", "file": "www-calib-25k.jsonl.gz", "rows": 25000, "unique": 25000, "bad": 0, "sha256": raw_sums.get("www-calib-25k.jsonl.gz", "8887082ccbbeb089cae0f06d6b2fcf748e57dec757353202619e2e88f764af13")},
        {"role": "quic-calib-25k-raw", "file": "quic-calib-25k.jsonl.gz", "rows": 25000, "unique": 25000, "bad": 0, "sha256": raw_sums.get("quic-calib-25k.jsonl.gz", "90005a22ce6c5c4b14bf7eb58ce20e68df29cf86dad1eafc5b6fdbf393dd67e4")},
        {"role": "ipv6-aaaa-bound-raw", "file": "ipv6-aaaa-bound.jsonl.gz", "rows": 61568, "unique": 61568, "bad": 0, "sha256": raw_sums.get("ipv6-aaaa-bound.jsonl.gz", "4610980c577aee31366ee1e5cd5a89a6bc1b2a0682b6ea441f27c8db3bb553b6")},
        {"role": "export-primary", "file": f_tranco.name, "rows": n_listed, "unique": n_listed, "bad": 0, "sha256": sha256_file(f_tranco)},
        {"role": "export-delta", "file": f_delta.name, "rows": len(delta["domain"]), "unique": len(delta["domain"]), "bad": 0, "sha256": sha256_file(f_delta)},
        {"role": "export-www-calib", "file": f_www.name, "rows": www_calib["domains"], "unique": www_calib["domains"], "bad": 0, "sha256": sha256_file(f_www)},
        {"role": "export-quic-calib", "file": f_quic.name, "rows": quic_calib["domains"], "unique": quic_calib["domains"], "bad": 0, "sha256": sha256_file(f_quic)},
        {"role": "export-ipv6-bound", "file": f_aaaa.name, "rows": ipv6_bound["no_address_domains"], "unique": ipv6_bound["no_address_domains"], "bad": 0, "sha256": sha256_file(f_aaaa)},
    ]

    campaigns = [
        {
            "id": "tranco-top1m",
            "target_set": "Tranco 648YX (2026-12-07) + 100% transient-timeout retry pass (34,236/34,236)",
            "mode": "--www-mode fallback",
            "rows": 1034236,
            "unique": n_listed,
            "reachable_label": f"{n_https:,}",
            "pqc_label": f"{n_pqc:,}",
        },
        {
            "id": "crux-top10k-delta",
            "target_set": "CrUX Top-10k origins absent from Tranco 648YX",
            "mode": "--www-mode fallback",
            "rows": len(delta["domain"]),
            "unique": len(delta["domain"]),
            "reachable_label": f"{delta_added_https:,}",
            "pqc_label": f"{delta_added_pqc:,}",
        },
        {
            "id": "www-calib-25k",
            "target_set": "Seeded stratified random sample (2,500 per Tranco decile)",
            "mode": "--www-mode both",
            "rows": www_calib["domains"],
            "unique": www_calib["domains"],
            "reachable_label": f"{www_calib['either_host_pqc_rate']['denom']:,}",
            "pqc_label": f"{www_calib['either_host_pqc_rate']['count']:,}",
        },
        {
            "id": "quic-calib-25k",
            "target_set": "Same 25,000 stratified domains over QUIC v1 / HTTP3 (UDP/443) + AAAA/HTTPS RR",
            "mode": "recon pqc-quic",
            "rows": quic_calib["domains"],
            "unique": quic_calib["domains"],
            "reachable_label": f"{quic_calib['quic_reachable']:,} (QUIC)",
            "pqc_label": f"{quic_calib['quic_pqc_of_quic']['count']:,} (QUIC)",
        },
        {
            "id": "ipv6-aaaa-bound",
            "target_set": "All 61,568 IPv4 no_address domains from tranco-top1m (DNS AAAA/HTTPS/MX/NS)",
            "mode": "recon pqc-aaaa",
            "rows": ipv6_bound["no_address_domains"],
            "unique": ipv6_bound["no_address_domains"],
            "reachable_label": f"{ipv6_bound['has_aaaa_any']:,} (AAAA)",
            "pqc_label": "N/A",
        },
    ]

    output = {
        "schema": SCHEMA_VERSION,
        "metadata": {
            "title": "Web Popularity and Post-Quantum TLS 1.3 Readiness: Tranco Top-1M Census and CrUX Cross-Validation",
            "author": "fr0g",
            "author_email": "fr0g@66723067.io",
            "measurement_date_utc": "2026-12-08",
            "measurement_window_utc": "2026-12-08T04:36Z to 2026-12-08T07:54Z",
            "vantage": "AWS us-east-1 t3.micro Linux (IPv4-only, VPC DNS resolver)",
            "scanner": "r3dfr0g recon pqc / pqc-quic / pqc-aaaa (rev 3fa52369, Go 1.27.3 crypto/tls)",
            "tranco_list_id": "648YX",
            "tranco_created_utc": "2026-12-07T22:00:02Z",
            "tranco_providers": ["crux", "farsight", "majestic", "radar", "umbrella"],
            "tranco_combination": "dowdall",
            "crux_source": "CrUX Global Top-1M (crux-current.csv.gz)",
            "bgp_source": "RouteViews IPv4 pfx2as (2026-12-06, 1,176,011 prefixes)",
            "as_org_source": "CAIDA as-org2info (2026-12-01, 123,514 organizations)",
            "calib_seed": 20261208,
        },
        "campaigns": campaigns,
        "provenance": provenance,
        "summary": summary,
        "tranco_strata": {
            "log_rank_bins": log_rank_bins,
            "deciles": decile_bins,
        },
        "crux_tiers": {
            "overlap_listed": sum(crux_rows_listed.values()) - delta_added_listed,
            "delta_listed": delta_added_listed,
            "combined_listed": sum(crux_rows_listed.values()),
            "combined_https": int(len(crux_all_y)),
            "combined_pqc": int(np.sum(crux_all_y == 1)),
            "tiers": crux_tiers,
        },
        "correlations": correlations,
        "architecture_gap": arch_gap,
        "kitagawa": kitagawa,
        "models": models,
        "providers": {
            "total_providers": len(providers),
            "top_providers": providers[:15],
            "all_providers": providers,
        },
        "asn_concentration": asn_concentration,
        "cryptography": cryptography,
        "calibrations": {
            "www_calib_25k": www_calib,
            "quic_calib_25k": quic_calib,
            "ipv6_aaaa_bound": ipv6_bound,
        },
        "ecosystem": {
            "top_tlds": top_tlds,
            "top_cas": top_cas,
            "latency": latency,
        },
    }

    out_path = Path(args.out)
    out_path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({out_path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
