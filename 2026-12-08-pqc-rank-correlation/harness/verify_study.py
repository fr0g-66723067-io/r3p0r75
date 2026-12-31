#!/usr/bin/env python3
"""Read-only integrity, parity, and prose hygiene gate for the PQC TLS study.

Uses only the Python 3 standard library. Verifies:
  1. analysis.json schema and internal count/algebraic conservation.
  2. Optional numeric parity against archived reference stats.json & calib_stats.json.
  3. Presence and non-emptiness of all required figures, docs, and compiled PDF.
  4. Zero em-dashes (U+2014) across docs, Typst source, and SVG figures.
  5. Zero legacy R references or local workstation path leaks in committed files.
  6. Deterministic byte-identical output from render_report.py and render_typst.py.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED_FIG_STEMS = [
    "fig1_denominators_ranks",
    "fig2_tranco_vs_crux",
    "fig3_confounder_kitagawa",
    "fig4_providers_concentration",
    "fig5_regression_forest",
    "fig6_calibrations",
    "fig7_tlds_cas",
]

FORBIDDEN_SUBSTRINGS = [
    "/home/fr0g/",
    "r_snippets",
    "INTRO_STATISTICS_GUIDE",
    "Rscript",
    "Posit Cloud",
    "-r.csv.gz",
]


def assert_close(label: str, actual: float, expected: float, tol: float = 1e-4) -> None:
    if abs(actual - expected) > tol:
        raise AssertionError(f"Parity mismatch for {label}: actual={actual} expected={expected} (tol={tol})")


def check_conservation(data: dict) -> None:
    assert data.get("schema") == "r3dfr0g.pqc.analysis.v1", f"unexpected schema: {data.get('schema')}"
    s = data["summary"]
    assert s["listed_domains"] == 1_000_000
    oc_sum = sum(o["count"] for o in s["outcome_counts"])
    assert oc_sum == s["listed_domains"], f"outcome sum {oc_sum} != {s['listed_domains']}"
    ph_sum = sum(s["primary_host_counts"].values())
    assert ph_sum == s["listed_domains"], f"primary_host sum {ph_sum} != {s['listed_domains']}"
    https_outcomes = (
        s["pqc_std"]
        + s["tls13_classical"]
        + s["pqc_draft_only"]
        + s["tls12_or_lower"]
        + s["pqc_ch_intolerant"]
    )
    assert https_outcomes == s["https_reachable"], f"https partition {https_outcomes} != {s['https_reachable']}"
    # tls13_capable includes hosts that negotiated TLS 1.3 directly or via Probe 2a classical fallback
    direct_t13 = s["pqc_std"] + s["tls13_classical"] + s["pqc_draft_only"]
    assert direct_t13 <= s["tls13_capable"] <= direct_t13 + s["pqc_ch_intolerant"]

    # Bin & decile conservation
    bins = data["tranco_strata"]["log_rank_bins"]
    decs = data["tranco_strata"]["deciles"]
    assert len(bins) == 8 and len(decs) == 10
    assert sum(b["listed"] for b in bins) == s["listed_domains"]
    assert sum(b["https"] for b in bins) == s["https_reachable"]
    assert sum(b["pqc_std"] for b in bins) == s["pqc_std"]
    assert sum(d["https"] for d in decs) == s["https_reachable"]
    assert sum(d["pqc_std"] for d in decs) == s["pqc_std"]

    # Architecture split conservation
    ag = data["architecture_gap"]
    assert ag["managed_edge"]["denom"] + ag["non_cdn"]["denom"] == s["https_reachable"]
    assert ag["managed_edge"]["count"] + ag["non_cdn"]["count"] == s["pqc_std"]

    # Kitagawa algebraic identity
    for k in data["kitagawa"]:
        assert_close(
            f"kitagawa {k['comparison']} identity",
            k["composition_effect"] + k["rate_effect"],
            k["total_gap"],
            tol=1e-9,
        )

    # Logistic models converged & have clustered SEs
    assert len(data["models"]) == 4
    for m in data["models"]:
        assert m["converged"] is True, f"model did not converge: {m['name']}"
        assert m["clusters"] > 10_000

    # Calibration conservation
    www = data["calibrations"]["www_calib_25k"]
    assert www["both_reachable"] + www["apex_only_reachable"] + www["www_only_reachable"] + www["neither_reachable"] == www["domains"]
    assert www["both_pqc"] + www["apex_pqc_www_not"] + www["www_pqc_apex_not"] + www["neither_pqc"] == www["both_reachable"]

    quic = data["calibrations"]["quic_calib_25k"]
    assert quic["both_pqc"] + quic["tcp_pqc_quic_downgrade"] + quic["quic_pqc_tcp_upgrade"] + quic["neither_pqc"] == quic["both_tcp_quic"]

    ipv6 = data["calibrations"]["ipv6_aaaa_bound"]
    assert sum(d["n"] for d in ipv6["by_decile"]) == ipv6["no_address_domains"]
    assert sum(d["has_aaaa"] for d in ipv6["by_decile"]) == ipv6["has_aaaa_any"]


def check_reference_parity(data: dict, ref_stats: dict, ref_calib: dict) -> None:
    assert_close("pqc_of_https", data["summary"]["pqc_of_https"]["rate"], ref_stats["summary"]["pqc_of_https"]["rate"], 1e-6)
    assert_close("pqc_of_tls13", data["summary"]["pqc_of_tls13"]["rate"], ref_stats["summary"]["pqc_of_tls13"]["rate"], 1e-6)
    assert_close("pqc_of_listed", data["summary"]["pqc_of_listed"]["rate"], ref_stats["summary"]["pqc_of_listed"]["rate"], 1e-6)
    assert_close("hhi_https", data["asn_concentration"]["https"]["hhi"], ref_stats["asn_concentration"]["hhi_https"], 1e-5)
    assert_close("hhi_pqc", data["asn_concentration"]["pqc"]["hhi"], ref_stats["asn_concentration"]["hhi_pqc"], 1e-5)
    for i in range(6):
        assert_close(f"corr[{i}].spearman_rho", data["correlations"][i]["spearman_rho"], ref_stats["correlations"][i]["spearman_rho"], 1e-4)
        assert_close(f"corr[{i}].auroc", data["correlations"][i]["auroc"], ref_stats["correlations"][i]["auroc"], 1e-4)
    for i in range(2):
        assert_close(f"kitagawa[{i}].comp", data["kitagawa"][i]["composition_effect"], ref_stats["kitagawa"][i]["composition_effect"], 1e-5)
        assert_close(f"kitagawa[{i}].rate", data["kitagawa"][i]["rate_effect"], ref_stats["kitagawa"][i]["rate_effect"], 1e-5)
    for i in range(4):
        nt = [t for t in data["models"][i]["terms"] if t["name"] == "log10(rank)"][0]
        ot = [t for t in ref_stats["models"][i]["terms"] if t["name"] == "log10(rank)"][0]
        assert_close(f"model[{i}].beta", nt["beta"], ot["beta"], 5e-4)
        assert_close(f"model[{i}].naive_se", nt["naive_se"], ot["naive_se"], 5e-4)
        assert_close(f"model[{i}].cluster_se", nt["cluster_se"], ot["cluster_se"], 5e-4)
        assert_close(f"model[{i}].cluster_p", nt["cluster_p"], ot["cluster_p"], 2e-3)
    assert_close(
        "www_discordance",
        data["calibrations"]["www_calib_25k"]["discordance_of_both"]["rate"],
        ref_stats["www_calibration"]["discordance_of_both"]["rate"],
        1e-6,
    )
    assert_close(
        "quic_pqc_of_quic",
        data["calibrations"]["quic_calib_25k"]["quic_pqc_of_quic"]["rate"],
        ref_calib["quic_calib_25k"]["quic_pqc_of_quic"]["rate"],
        1e-6,
    )
    assert_close(
        "ipv6_only_of_top1m",
        data["calibrations"]["ipv6_aaaa_bound"]["ipv6_only_of_top1m"]["rate"],
        ref_calib["ipv6_aaaa_bound"]["ipv6_only_of_top1m"]["rate"],
        1e-6,
    )


def check_files_and_hygiene(root: Path) -> None:
    required_files = [
        root / "README.md",
        root / "METHODOLOGY.md",
        root / "REPORT.md",
        root / "REPORT.typ",
        root / "REPORT.pdf",
        root / "analysis.json",
        root / "CITATION.cff",
        root / "LICENSE",
    ]
    for stem in EXPECTED_FIG_STEMS:
        required_files.append(root / "figures" / f"{stem}.svg")
        required_files.append(root / "figures" / f"{stem}.pdf")
        required_files.append(root / "figures" / "linkedin" / f"{stem}.png")

    for path in required_files:
        assert path.is_file() and path.stat().st_size > 0, f"missing or empty required artifact: {path}"

    # Ensure zero legacy R files exist
    r_files = list(root.rglob("*.R")) + list(root.rglob("*.Rmd"))
    assert not r_files, f"legacy R files remain: {r_files}"
    assert not (root / "INTRO_STATISTICS_GUIDE.md").exists(), "legacy INTRO_STATISTICS_GUIDE.md still exists"

    # Zero em-dashes across all markdown, typst, and SVG artifacts
    text_targets = [
        root / "README.md",
        root / "METHODOLOGY.md",
        root / "REPORT.md",
        root / "REPORT.typ",
        root / "CITATION.cff",
    ] + [root / "figures" / f"{stem}.svg" for stem in EXPECTED_FIG_STEMS]

    for path in text_targets:
        content = path.read_text(encoding="utf-8")
        if "\u2014" in content:
            raise AssertionError(f"Em-dash (U+2014) found in {path}")
        if path.suffix in (".md", ".typ", ".cff"):
            for bad in FORBIDDEN_SUBSTRINGS:
                if bad in content:
                    raise AssertionError(f"Forbidden substring {bad!r} found in {path}")

    # Deterministic renderer check
    with tempfile.TemporaryDirectory() as tmp:
        tmp_md = Path(tmp) / "REPORT.md"
        tmp_typ = Path(tmp) / "REPORT.typ"
        subprocess.run(
            [sys.executable, str(root / "harness" / "render_report.py"), "--analysis", str(root / "analysis.json"), "--out", str(tmp_md)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        subprocess.run(
            [sys.executable, str(root / "harness" / "render_typst.py"), "--analysis", str(root / "analysis.json"), "--out", str(tmp_typ)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        assert tmp_md.read_bytes() == (root / "REPORT.md").read_bytes(), "REPORT.md is not deterministic"
        assert tmp_typ.read_bytes() == (root / "REPORT.typ").read_bytes(), "REPORT.typ is not deterministic"


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify PQC TLS study integrity, parity, and prose hygiene.")
    ap.add_argument("--root", default=".", help="Study root directory")
    ap.add_argument("--analysis", default="analysis.json")
    ap.add_argument("--reference-stats", default="", help="Optional archived stats.json for parity check")
    ap.add_argument("--reference-calib", default="", help="Optional archived calib_stats.json for parity check")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    analysis_path = Path(args.analysis)
    if not analysis_path.is_absolute():
        analysis_path = root / analysis_path
    data = json.loads(analysis_path.read_text(encoding="utf-8"))

    check_conservation(data)
    if args.reference_stats and args.reference_calib:
        ref_stats = json.loads(Path(args.reference_stats).read_text(encoding="utf-8"))
        ref_calib = json.loads(Path(args.reference_calib).read_text(encoding="utf-8"))
        check_reference_parity(data, ref_stats, ref_calib)
        print("OK: numeric parity confirmed against archived stats.json and calib_stats.json")

    check_files_and_hygiene(root)
    print("OK: schema conservation, 7 figures, zero em-dashes, zero R/path residue, and deterministic renders verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
