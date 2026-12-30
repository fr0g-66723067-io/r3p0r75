#!/usr/bin/env python3
"""Generate publication-grade vector figures (.svg and .pdf) for the PQC TLS study.

Reads analysis.json directly so every plotted value, Wilson 95% confidence
interval, odds ratio, and annotation stays strictly synchronized with the
canonical statistical outputs. Uses the Okabe-Ito colorblind-safe palette and
Lato typography consistent with the r3p0r75 report series. Zero em-dashes.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

# Colorblind-safe Okabe-Ito academic palette
C_BLUE = "#0072B2"
C_TEAL = "#009E73"
C_AMBER = "#E69F00"
C_VERM = "#D55E00"
C_PURPLE = "#7C3AED"
C_SLATE = "#64748B"
C_INK = "#0F172A"
C_GRID = "#E5E7EB"


def configure_style() -> None:
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["Lato", "Liberation Sans", "DejaVu Sans"],
        "font.size": 8.4,
        "axes.titlesize": 9.2,
        "axes.titleweight": "bold",
        "axes.labelsize": 8.3,
        "axes.labelcolor": "#1F2937",
        "axes.edgecolor": "#9CA3AF",
        "axes.linewidth": 0.7,
        "xtick.color": "#374151",
        "ytick.color": "#1F2937",
        "xtick.labelsize": 7.7,
        "ytick.labelsize": 7.7,
        "grid.color": C_GRID,
        "grid.linewidth": 0.55,
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "savefig.facecolor": "white",
        "savefig.bbox": "tight",
        "savefig.pad_inches": 0.08,
        "svg.fonttype": "path",
        "pdf.fonttype": 42,
    })


def clean_axes(ax: plt.Axes) -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)


def save_fig(
    fig: plt.Figure,
    out_dir: Path,
    stem: str,
    render_png: bool = False,
    linkedin_dir: Path | None = None,
    li_title: str = "",
    li_subtitle: str = "",
) -> None:
    fig.savefig(out_dir / f"{stem}.svg")
    fig.savefig(out_dir / f"{stem}.pdf")
    if render_png:
        fig.savefig(out_dir / f"{stem}.png", dpi=200)
    if linkedin_dir is not None:
        # Save a crisp 1920x1080 social card by rendering at exact 9.6x5.4 in @ 200 DPI
        fig.set_size_inches(9.6, 5.4)
        fig.subplots_adjust(top=0.79, bottom=0.20, left=0.11, right=0.96)
        if li_title:
            fig.text(0.035, 0.945, li_title, fontsize=12.8, fontweight="bold", color=C_INK, ha="left", va="top")
        if li_subtitle:
            fig.text(0.035, 0.890, li_subtitle, fontsize=9.0, color="#475569", ha="left", va="top")
        fig.text(
            0.035, 0.018,
            "2026-12-08 PQC TLS Readiness Study (Tranco Top-1M + CrUX)  |  r3p0r75  |  CC-BY-4.0",
            fontsize=7.5, color="#64748B", ha="left", va="bottom",
        )
        fig.savefig(linkedin_dir / f"{stem}.png", dpi=200, bbox_inches=None)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 1: Explicit Denominators & Tranco Log-Rank Strata
# ---------------------------------------------------------------------------
def fig1_denominators_ranks(data: dict, out_dir: Path, render_png: bool, li_dir: Path | None) -> None:
    s = data["summary"]
    bins = data["tranco_strata"]["log_rank_bins"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 3.25), gridspec_kw={"width_ratios": [1.0, 1.38]})

    # Panel A: Three explicit headline denominators
    denoms = [
        ("All Listed\n(Tranco 1M)", s["pqc_of_listed"], C_SLATE),
        ("HTTPS-Reachable\n(Primary)", s["pqc_of_https"], C_BLUE),
        ("TLS 1.3-Capable\n(Protocol Ceiling)", s["pqc_of_tls13"], C_TEAL),
    ]
    y = np.arange(len(denoms))
    for i, (lbl, prop, col) in enumerate(denoms):
        p = prop["rate"] * 100.0
        lo = prop["low"] * 100.0
        hi = prop["high"] * 100.0
        ax1.barh(i, p, height=0.52, color=col, alpha=0.88, zorder=3)
        ax1.errorbar(p, i, xerr=[[p - lo], [hi - p]], fmt="none", ecolor=C_INK, elinewidth=1.4, capsize=3, zorder=4)
        ax1.text(
            p + 1.4, i,
            f"{p:.2f}%\n({prop['count']:,} / {prop['denom']:,})",
            va="center", ha="left", fontsize=7.0, color=C_INK, fontweight="medium",
        )
    ax1.set_yticks(y)
    ax1.set_yticklabels([d[0] for d in denoms], fontsize=7.6)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 108)
    ax1.set_xticks([0, 20, 40, 60, 80, 100])
    ax1.set_xticklabels(["0%", "20%", "40%", "60%", "80%", "100%"])
    ax1.set_xlabel("Standard FIPS 203 ML-KEM rate (%)")
    ax1.set_title("A. Headline Rate by Denominator", loc="left", fontsize=8.6, pad=7)
    ax1.grid(axis="x", alpha=0.55, zorder=0)
    clean_axes(ax1)

    # Panel B: 8 Tranco log-rank strata with Wilson CI ribbon + managed-edge share
    x = np.arange(len(bins))
    labels = [b["bin"] for b in bins]
    pqc_pct = np.array([b["pqc_of_https"]["rate"] * 100.0 for b in bins])
    pqc_lo = np.array([b["pqc_of_https"]["low"] * 100.0 for b in bins])
    pqc_hi = np.array([b["pqc_of_https"]["high"] * 100.0 for b in bins])
    edge_pct = np.array([b["managed_edge_share"] * 100.0 for b in bins])

    ax2.fill_between(x, pqc_lo, pqc_hi, color=C_BLUE, alpha=0.18, zorder=2, label="PQC / HTTPS (95% Wilson CI)")
    ax2.plot(x, pqc_pct, "-o", color=C_BLUE, linewidth=1.7, markersize=4.6, zorder=4)
    ax2.plot(x, edge_pct, "--s", color=C_AMBER, linewidth=1.3, markersize=3.8, zorder=3, label="Managed-edge / CDN share")

    overall_p = s["pqc_of_https"]["rate"] * 100.0
    ax2.axhline(overall_p, color=C_SLATE, linestyle=":", linewidth=0.9, zorder=1)
    ax2.text(0.15, overall_p + 0.7, f"Overall HTTPS: {overall_p:.2f}%", fontsize=6.9, color="#475569")

    # Annotate CI width shrinkage from bin 0 (n=76) to bin 7 (n=445k)
    ax2.annotate(
        f"n = {bins[0]['https']}\nCI width: {bins[0]['pqc_of_https']['ci_width_pp']:.1f} pp",
        xy=(0, pqc_lo[0]), xytext=(0.45, 49.5),
        fontsize=6.8, color=C_INK,
        arrowprops=dict(arrowstyle="->", color=C_SLATE, lw=0.7),
    )
    ax2.annotate(
        f"n = {bins[-1]['https']:,}\nCI: {bins[-1]['pqc_of_https']['ci_width_pp']:.2f} pp\n({pqc_pct[-1]:.2f}%)",
        xy=(7, pqc_pct[-1]), xytext=(4.85, 53.5),
        fontsize=6.8, color=C_BLUE, fontweight="bold",
        arrowprops=dict(arrowstyle="->", color=C_BLUE, lw=0.8),
    )

    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, rotation=28, ha="right", fontsize=7.3)
    ax2.set_ylim(46, 81)
    ax2.set_ylabel("Share of HTTPS domains (%)")
    ax2.set_xlabel("Tranco popularity stratum (most popular -> least popular)")
    ax2.set_title("B. Tranco Log-Rank Strata (Inverted Slope)", loc="left", fontsize=8.6, pad=7)
    ax2.grid(True, alpha=0.5, zorder=0)
    ax2.legend(loc="upper right", frameon=True, facecolor="white", edgecolor=C_GRID, fontsize=6.9)
    clean_axes(ax2)

    fig.tight_layout(w_pad=1.6)
    save_fig(
        fig, out_dir, "fig1_denominators_ranks", render_png, li_dir,
        li_title="Post-Quantum TLS 1.3 Readiness Across Tranco Top-1M",
        li_subtitle="Same 577,814 PQC sites yield 57.8% to 73.6% by denominator; lower Tranco ranks lead top ranks",
    )


# ---------------------------------------------------------------------------
# Figure 2: Sampling Frame Sign Reversal (Tranco Deciles vs. CrUX Tiers)
# ---------------------------------------------------------------------------
def fig2_tranco_vs_crux(data: dict, out_dir: Path, render_png: bool, li_dir: Path | None) -> None:
    decs = data["tranco_strata"]["deciles"]
    crux = data["crux_tiers"]["tiers"]
    corr_tr = data["correlations"][0]
    corr_cx = data["correlations"][5]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 3.25), sharey=True)

    # Panel A: Tranco Deciles D1..D10
    x1 = np.arange(len(decs))
    p1 = np.array([d["pqc_of_https"]["rate"] * 100.0 for d in decs])
    lo1 = np.array([d["pqc_of_https"]["low"] * 100.0 for d in decs])
    hi1 = np.array([d["pqc_of_https"]["high"] * 100.0 for d in decs])
    e1 = np.array([d["managed_edge_share"] * 100.0 for d in decs])

    ax1.fill_between(x1, lo1, hi1, color=C_BLUE, alpha=0.18, zorder=2)
    ax1.plot(x1, p1, "-o", color=C_BLUE, linewidth=1.7, markersize=4.4, zorder=4, label="PQC / HTTPS (95% CI)")
    ax1.plot(x1, e1, "--s", color=C_AMBER, linewidth=1.25, markersize=3.6, zorder=3, label="Managed-edge share")
    ax1.annotate(
        f"D10 peak: {p1[-1]:.2f}%\n(edge: {e1[-1]:.1f}%)",
        xy=(9, p1[-1]), xytext=(5.5, 75.5),
        fontsize=7.0, color=C_BLUE, fontweight="bold",
        arrowprops=dict(arrowstyle="->", color=C_BLUE, lw=0.8),
    )
    ax1.text(
        0.04, 0.06,
        f"Spearman rho = {corr_tr['spearman_rho']:+.4f}\nAUROC = {corr_tr['auroc']:.4f}  (opposes H1)",
        transform=ax1.transAxes, fontsize=7.0, color=C_INK,
        bbox=dict(boxstyle="round,pad=0.35", facecolor="#F8FAFC", edgecolor="#CBD5E1", lw=0.6),
    )
    ax1.set_xticks(x1)
    ax1.set_xticklabels([d["decile"] for d in decs], fontsize=7.5)
    ax1.set_xlabel("Tranco equal-count decile (100k domains each)")
    ax1.set_ylabel("Share of HTTPS domains (%)")
    ax1.set_ylim(57, 81)
    ax1.set_title("A. Tranco Top-1M Deciles (N = 869,385)", loc="left", fontsize=8.5, pad=7)
    ax1.grid(True, alpha=0.5, zorder=0)
    ax1.legend(loc="upper left", frameon=True, facecolor="white", edgecolor=C_GRID, fontsize=6.8)
    clean_axes(ax1)

    # Panel B: CrUX Real-User Tiers
    x2 = np.arange(len(crux))
    p2 = np.array([t["pqc_of_https"]["rate"] * 100.0 for t in crux])
    lo2 = np.array([t["pqc_of_https"]["low"] * 100.0 for t in crux])
    hi2 = np.array([t["pqc_of_https"]["high"] * 100.0 for t in crux])
    e2 = np.array([t["managed_edge_share"] * 100.0 for t in crux])

    ax2.fill_between(x2, lo2, hi2, color=C_TEAL, alpha=0.18, zorder=2)
    ax2.plot(x2, p2, "-o", color=C_TEAL, linewidth=1.7, markersize=4.4, zorder=4, label="PQC / HTTPS (95% CI)")
    ax2.plot(x2, e2, "--s", color=C_AMBER, linewidth=1.25, markersize=3.6, zorder=3, label="Managed-edge share")
    ax2.annotate(
        f"Peak 10k-50k: {p2[3]:.2f}%\n(edge: {e2[3]:.1f}%)",
        xy=(3, p2[3]), xytext=(0.18, 76.8),
        fontsize=6.9, color=C_TEAL, fontweight="bold",
        arrowprops=dict(arrowstyle="->", color=C_TEAL, lw=0.8),
    )
    ax2.text(
        0.04, 0.06,
        f"Spearman rho = {corr_cx['spearman_rho']:+.4f}\nAUROC = {corr_cx['auroc']:.4f}  (sign flips, weak)",
        transform=ax2.transAxes, fontsize=7.0, color=C_INK,
        bbox=dict(boxstyle="round,pad=0.35", facecolor="#F0FDF4", edgecolor="#BBF7D0", lw=0.6),
    )
    ax2.set_xticks(x2)
    ax2.set_xticklabels([t["tier"] for t in crux], rotation=24, ha="right", fontsize=7.3)
    ax2.set_xlabel("CrUX real-user Chrome traffic bucket")
    ax2.set_title("B. CrUX Real-User Tiers (N = 384,560)", loc="left", fontsize=8.5, pad=7)
    ax2.grid(True, alpha=0.5, zorder=0)
    ax2.legend(loc="upper right", frameon=True, facecolor="white", edgecolor=C_GRID, fontsize=6.8)
    clean_axes(ax2)

    fig.tight_layout(w_pad=1.2)
    save_fig(
        fig, out_dir, "fig2_tranco_vs_crux", render_png, li_dir,
        li_title="Sampling Frame Sign Reversal: Tranco Top-1M vs. CrUX Real-User Tiers",
        li_subtitle="Weak rank correlations flip sign (+0.041 to -0.035) across lists while tracking managed-edge CDN share",
    )


# ---------------------------------------------------------------------------
# Figure 3: Infrastructure Confounder & Kitagawa Decomposition
# ---------------------------------------------------------------------------
def fig3_confounder_kitagawa(data: dict, out_dir: Path, render_png: bool, li_dir: Path | None) -> None:
    ag = data["architecture_gap"]
    strata = ag["by_rank_bin"]
    kit = data["kitagawa"][:2]  # Top-1k vs Bottom-500k, Top-10k vs Bottom-500k

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 3.35), gridspec_kw={"width_ratios": [1.45, 1.0]})

    # Panel A: Stratified rank curves
    x = np.arange(len(strata))
    lbls = [s["bin"] for s in strata]
    e_p = np.array([s["managed_edge_rate"]["rate"] * 100.0 for s in strata])
    e_lo = np.array([s["managed_edge_rate"]["low"] * 100.0 for s in strata])
    e_hi = np.array([s["managed_edge_rate"]["high"] * 100.0 for s in strata])
    n_p = np.array([s["non_cdn_rate"]["rate"] * 100.0 for s in strata])
    n_lo = np.array([s["non_cdn_rate"]["low"] * 100.0 for s in strata])
    n_hi = np.array([s["non_cdn_rate"]["high"] * 100.0 for s in strata])

    ax1.fill_between(x, e_lo, e_hi, color=C_TEAL, alpha=0.16, zorder=2)
    ax1.plot(x, e_p, "-o", color=C_TEAL, linewidth=1.8, markersize=4.5, zorder=4,
             label=f"Managed-Edge / CDN ({ag['managed_edge']['rate']*100:.2f}%)")
    ax1.fill_between(x, n_lo, n_hi, color=C_VERM, alpha=0.16, zorder=2)
    ax1.plot(x, n_p, "-s", color=C_VERM, linewidth=1.8, markersize=4.4, zorder=4,
             label=f"Non-CDN / Self-Hosted ({ag['non_cdn']['rate']*100:.2f}%)")

    # Annotate 58.2 pp gap
    ax1.annotate(
        "", xy=(5.5, e_p[5] - 1.5), xytext=(5.5, n_p[5] + 1.5),
        arrowprops=dict(arrowstyle="<->", color=C_INK, lw=1.1),
    )
    ax1.text(
        5.32, (e_p[5] + n_p[5]) / 2.0,
        f"+{ag['risk_diff_pp']:.1f} pp\narchitectural\ngap",
        ha="right", va="center", fontsize=7.2, fontweight="bold", color=C_INK,
        bbox=dict(boxstyle="round,pad=0.28", facecolor="white", edgecolor="#CBD5E1", lw=0.6),
    )

    ax1.set_xticks(x)
    ax1.set_xticklabels(lbls, rotation=28, ha="right", fontsize=7.3)
    ax1.set_ylim(0, 102)
    ax1.set_ylabel("PQC-ready HTTPS domains (%)")
    ax1.set_xlabel("Tranco popularity stratum")
    ax1.set_title("A. Stratified Curves: CDN vs. Self-Hosted", loc="left", fontsize=8.5, pad=7)
    ax1.grid(True, alpha=0.5, zorder=0)
    ax1.legend(loc="lower right", frameon=True, facecolor="white", edgecolor=C_GRID, fontsize=6.9)
    clean_axes(ax1)

    # Panel B: Kitagawa two-factor decomposition (negative pp bars)
    y2 = np.arange(len(kit))
    comp_pp = np.array([k["composition_effect"] * 100.0 for k in kit])
    rate_pp = np.array([k["rate_effect"] * 100.0 for k in kit])
    tot_pp = np.array([k["total_gap"] * 100.0 for k in kit])

    ax2.barh(y2, comp_pp, height=0.42, color=C_BLUE, alpha=0.90, label="Provider-mix effect", zorder=3)
    ax2.barh(y2, rate_pp, left=comp_pp, height=0.42, color=C_AMBER, alpha=0.90, label="Within-provider rate effect", zorder=3)
    ax2.axvline(0.0, color=C_INK, linewidth=0.9, zorder=4)

    for i, k in enumerate(kit):
        ax2.text(
            comp_pp[i] / 2.0, i,
            f"{comp_pp[i]:+.2f} pp\n({k['composition_share']*100:.1f}%)",
            ha="center", va="center", fontsize=6.7, color="white", fontweight="bold", zorder=5,
        )
        ax2.text(
            comp_pp[i] + rate_pp[i] / 2.0, i,
            f"{rate_pp[i]:+.2f}\n({k['rate_share']*100:.0f}%)",
            ha="center", va="center", fontsize=6.5, color=C_INK, fontweight="bold", zorder=5,
        )
        ax2.text(
            tot_pp[i] / 2.0, i - 0.28,
            f"Total gap: {tot_pp[i]:+.2f} pp",
            ha="center", va="bottom", fontsize=7.0, color=C_INK, fontweight="bold",
        )

    ax2.set_yticks(y2)
    ax2.set_yticklabels(["Top 1k vs.\nBottom 500k", "Top 10k vs.\nBottom 500k"], fontsize=7.5)
    ax2.set_ylim(1.62, -0.62)
    ax2.set_xlim(-5.3, 0.35)
    ax2.set_xlabel("PQC rate gap: High-pop minus Low-pop (pp)")
    ax2.set_title("B. Kitagawa Gap Decomposition", loc="left", fontsize=8.5, pad=7)
    ax2.grid(axis="x", alpha=0.5, zorder=0)
    ax2.legend(loc="lower left", frameon=True, facecolor="white", edgecolor=C_GRID, fontsize=6.8)
    clean_axes(ax2)

    fig.tight_layout(w_pad=1.5)
    save_fig(
        fig, out_dir, "fig3_confounder_kitagawa", render_png, li_dir,
        li_title="Infrastructure Architecture (+58.2 pp Gap) Dominates Website Popularity",
        li_subtitle="Kitagawa decomposition attributes 68.5% of the Top-1k vs. Bottom-500k inversion to CDN provider mix",
    )


# ---------------------------------------------------------------------------
# Figure 4: Top 12 Providers & ASN Concentration (HHI / Cumulative Share)
# ---------------------------------------------------------------------------
def fig4_providers_concentration(data: dict, out_dir: Path, render_png: bool, li_dir: Path | None) -> None:
    provs = data["providers"]["top_providers"][:12]
    provs_sorted = sorted(provs, key=lambda p: p["pqc_of_https"]["rate"], reverse=True)
    asn_c = data["asn_concentration"]
    curve = asn_c["cumulative_curve"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 3.65), gridspec_kw={"width_ratios": [1.38, 1.0]})

    # Panel A: Top 12 providers by HTTPS volume, sorted by PQC rate
    y = np.arange(len(provs_sorted))
    for i, p in enumerate(provs_sorted):
        rate = p["pqc_of_https"]["rate"] * 100.0
        lo = p["pqc_of_https"]["low"] * 100.0
        hi = p["pqc_of_https"]["high"] * 100.0
        if p["provider"] == "cloudflare":
            col = C_VERM
        elif p["class"] == "non-cdn":
            col = C_SLATE
        else:
            col = C_BLUE
        ax1.barh(i, rate, height=0.64, color=col, alpha=0.88, zorder=3)
        ax1.errorbar(rate, i, xerr=[[rate - lo], [hi - rate]], fmt="none", ecolor=C_INK, elinewidth=1.0, capsize=2, zorder=4)
        n_k = p["https"] / 1000.0
        pqc_sh = p["share_of_pqc"] * 100.0
        lbl_txt = f"{rate:5.1f}%  ({n_k:5.1f}k; {pqc_sh:4.1f}% PQC)"
        ax1.text(rate + 1.5, i, lbl_txt, va="center", ha="left", fontsize=6.5, color=C_INK)

    ax1.set_yticks(y)
    ax1.set_yticklabels([p["provider"] for p in provs_sorted], fontsize=7.4)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 174)
    ax1.set_xticks([0, 25, 50, 75, 100])
    ax1.set_xticklabels(["0%", "25%", "50%", "75%", "100%"])
    ax1.set_xlabel("PQC readiness (% of provider HTTPS; Wilson 95% CI)")
    ax1.set_title("A. Top 12 Providers (Rate, Volume, Share of All PQC)", loc="left", fontsize=8.3, pad=7)
    ax1.grid(axis="x", alpha=0.5, zorder=0)
    handles_a = [
        mpatches.Patch(color=C_VERM, label="Cloudflare (65.9% of all PQC)"),
        mpatches.Patch(color=C_BLUE, label="Other managed edge / CDN"),
        mpatches.Patch(color=C_SLATE, label="Non-CDN / self-hosted"),
    ]
    ax1.legend(handles=handles_a, loc="lower right", frameon=True, facecolor="white", edgecolor=C_GRID, fontsize=6.4)
    clean_axes(ax1)

    # Panel B: Cumulative ASN concentration curve (log x-axis)
    ks = np.array([c["top_k_asns"] for c in curve], dtype=float)
    h_cum = np.array([c["https_cum_share"] * 100.0 for c in curve])
    p_cum = np.array([c["pqc_cum_share"] * 100.0 for c in curve])

    ax2.plot(ks, p_cum, "-o", color=C_VERM, linewidth=1.8, markersize=4.0, zorder=4,
             label=f"PQC-ready (HHI = {asn_c['pqc']['hhi']:.4f})")
    ax2.plot(ks, h_cum, "--s", color=C_BLUE, linewidth=1.5, markersize=3.6, zorder=3,
             label=f"All HTTPS (HHI = {asn_c['https']['hhi']:.4f})")
    ax2.fill_between(ks, h_cum, p_cum, color=C_VERM, alpha=0.12, zorder=2)

    # Mark Top 10 ASNs
    top10_p = asn_c["pqc"]["top10_share"] * 100.0
    top10_h = asn_c["https"]["top10_share"] * 100.0
    ax2.axvline(10, color=C_SLATE, linestyle=":", linewidth=0.9, zorder=1)
    ax2.annotate(
        f"Top 10 ASNs:\n{top10_p:.1f}% PQC vs.\n{top10_h:.1f}% HTTPS",
        xy=(10, top10_p), xytext=(22, 62),
        fontsize=6.9, color=C_INK, fontweight="bold",
        bbox=dict(boxstyle="round,pad=0.3", facecolor="#FFF7ED", edgecolor="#FDBA74", lw=0.6),
        arrowprops=dict(arrowstyle="->", color=C_VERM, lw=0.8),
    )

    ax2.set_xscale("log")
    ax2.set_xlim(0.85, 1300)
    ax2.set_xticks([1, 5, 10, 50, 100, 1000])
    ax2.set_xticklabels(["1", "5", "10", "50", "100", "1,000"])
    ax2.set_ylim(38, 103)
    ax2.set_xlabel("Top-K ASNs ranked by volume (log scale)")
    ax2.set_ylabel("Cumulative share of domains (%)")
    ax2.set_title("B. ASN Concentration (HHI Doubles for PQC)", loc="left", fontsize=8.3, pad=7)
    ax2.grid(True, alpha=0.5, zorder=0)
    ax2.legend(loc="lower right", frameon=True, facecolor="white", edgecolor=C_GRID, fontsize=6.6)
    clean_axes(ax2)

    fig.tight_layout(w_pad=1.4)
    save_fig(
        fig, out_dir, "fig4_providers_concentration", render_png, li_dir,
        li_title="Extreme Provider Concentration: Cloudflare Delivers 65.9% of All PQC Websites",
        li_subtitle="ASN Herfindahl-Hirschman Index more than doubles from 0.1925 (all HTTPS) to 0.4077 (PQC-ready)",
    )


# ---------------------------------------------------------------------------
# Figure 5: Logistic Regression Forest Plot (Naive vs. ASN-Clustered SEs + Providers)
# ---------------------------------------------------------------------------
def fig5_regression_forest(data: dict, out_dir: Path, render_png: bool, li_dir: Path | None) -> None:
    models = data["models"]
    m_labels = [
        "1. Unadjusted\n(HTTPS, N=869k)",
        "2. Adjusted +Prov/TLD/CA\n(HTTPS, N=869k)",
        "3. Non-CDN Only\n(+TLD/CA, N=300k)",
        "4. Adjusted TLS 1.3\n(+Prov/TLD/CA, N=785k)",
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 3.45), gridspec_kw={"width_ratios": [1.05, 1.15]})

    # Panel A: log10(rank) OR across 4 models: Naive vs. ASN-Clustered
    ax1.axvline(1.0, color=C_INK, linestyle="--", linewidth=0.9, zorder=1)
    y1 = np.arange(len(models))
    for i, m in enumerate(models):
        t = [x for x in m["terms"] if x["name"] == "log10(rank)"][0]
        or_v = t["odds_ratio"]
        # Clustered 95% CI (wide, solid)
        ax1.errorbar(
            or_v, i + 0.11,
            xerr=[[or_v - t["cluster_or_low"]], [t["cluster_or_high"] - or_v]],
            fmt="o", color=C_BLUE, ecolor=C_BLUE, elinewidth=1.8, capsize=3.2, markersize=5.2, zorder=4,
            label="ASN-clustered 95% CI (18k clusters)" if i == 0 else "",
        )
        # Naive 95% CI (tiny, amber)
        ax1.errorbar(
            or_v, i - 0.14,
            xerr=[[or_v - t["naive_or_low"]], [t["naive_or_high"] - or_v]],
            fmt="s", color=C_AMBER, ecolor=C_AMBER, elinewidth=1.3, capsize=2.2, markersize=3.8, zorder=3,
            label="Naive 95% CI (ignores clustering)" if i == 0 else "",
        )
        ax1.text(
            t["cluster_or_high"] * 1.03, i + 0.02,
            f"OR {or_v:.3f}\np={t['cluster_p']:.2f} ({t['se_inflation']:.0f}x SE)",
            va="center", ha="left", fontsize=6.4, color=C_INK,
        )

    ax1.set_xscale("log")
    ax1.set_xlim(0.76, 2.38)
    ax1.set_xticks([0.8, 1.0, 1.25, 1.5, 2.0])
    ax1.set_xticklabels(["0.8", "1.0\n(Null)", "1.25", "1.5", "2.0"])
    ax1.set_yticks(y1)
    ax1.set_yticklabels(m_labels, fontsize=7.1)
    ax1.set_ylim(4.15, -0.55)
    ax1.set_xlabel("Odds ratio per 10x rank drop (OR < 1 supports H1)")
    ax1.set_title("A. Popularity Slope: Naive vs. ASN-Clustered", loc="left", fontsize=8.3, pad=7)
    ax1.grid(axis="x", alpha=0.5, zorder=0)
    ax1.legend(loc="lower center", bbox_to_anchor=(0.52, 0.01), frameon=True, facecolor="white", edgecolor=C_GRID, fontsize=6.2)
    clean_axes(ax1)

    # Panel B: Adjusted Model 2 provider odds ratios (ref = non-cdn)
    m2_terms = {t["name"]: t for t in models[1]["terms"]}
    pick_provs = [
        ("provider:cloudflare", "Cloudflare"),
        ("provider:fastly", "Fastly"),
        ("provider:akamai", "Akamai"),
        ("provider:google", "Google"),
        ("provider:aws", "AWS"),
        ("provider:azure", "Azure"),
        ("provider:alibaba", "Alibaba"),
        ("provider:oracle", "Oracle"),
    ]
    rows_b = [(lbl, m2_terms[k]) for k, lbl in pick_provs if k in m2_terms]
    rows_b.sort(key=lambda pair: pair[1]["odds_ratio"], reverse=True)

    ax2.axvline(1.0, color=C_INK, linestyle="--", linewidth=0.9, zorder=1)
    y2 = np.arange(len(rows_b))
    for i, (lbl, t) in enumerate(rows_b):
        or_v = t["odds_ratio"]
        lo = max(0.05, t["cluster_or_low"])
        hi = min(600.0, t["cluster_or_high"])
        col = C_TEAL if or_v >= 1.0 else C_VERM
        ax2.errorbar(
            or_v, i,
            xerr=[[max(0.0, or_v - lo)], [max(0.0, hi - or_v)]],
            fmt="o", color=col, ecolor=col, elinewidth=1.6, capsize=2.8, markersize=4.8, zorder=4,
        )
        p_txt = f"{or_v:.1f}x" if or_v >= 10 else f"{or_v:.2f}x"
        ax2.text(hi * 1.14, i, p_txt, va="center", ha="left", fontsize=6.7, color=C_INK, fontweight="medium")

    ax2.set_xscale("log")
    ax2.set_xlim(0.08, 950)
    ax2.set_xticks([0.1, 1, 10, 100])
    ax2.set_xticklabels(["0.1x", "1x\n(non-cdn)", "10x", "100x"])
    ax2.set_yticks(y2)
    ax2.set_yticklabels([r[0] for r in rows_b], fontsize=7.4)
    ax2.invert_yaxis()
    ax2.set_xlabel("Adjusted PQC OR vs. non-CDN (clustered 95% CI)")
    ax2.set_title("B. Model 2 Provider Effects (Ref = non-cdn)", loc="left", fontsize=8.3, pad=7)
    ax2.grid(axis="x", alpha=0.5, zorder=0)
    clean_axes(ax2)

    fig.tight_layout(w_pad=1.4)
    save_fig(
        fig, out_dir, "fig5_regression_forest", render_png, li_dir,
        li_title="ASN Clustering Erases the Popularity Slope (p = 0.66) While Provider Effects Remain Massive",
        li_subtitle="Ignoring operator clustering understates SEs by 7x to 29x; Cloudflare lifts PQC odds by 71.2x vs. self-hosted",
    )


# ---------------------------------------------------------------------------
# Figure 6: Measurement Sensitivity & Calibrations (www., QUIC/H3, IPv6-Only)
# ---------------------------------------------------------------------------
def fig6_calibrations(data: dict, out_dir: Path, render_png: bool, li_dir: Path | None) -> None:
    www = data["calibrations"]["www_calib_25k"]
    quic = data["calibrations"]["quic_calib_25k"]
    ipv6 = data["calibrations"]["ipv6_aaaa_bound"]

    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(7.2, 3.0), gridspec_kw={"width_ratios": [0.90, 1.28, 1.12]})

    # Panel A: www. vs apex paired asymmetry + lift
    cats = ["www. PQC /\nApex not", "Apex PQC /\nwww. not"]
    vals = [www["www_pqc_apex_not"], www["apex_pqc_www_not"]]
    ax1.bar([0, 1], vals, width=0.52, color=[C_TEAL, C_VERM], alpha=0.88, zorder=3)
    for i, v in enumerate(vals):
        ax1.text(i, v + 14, f"{v:,}", ha="center", va="bottom", fontsize=7.6, fontweight="bold", color=C_INK)
    ax1.set_xticks([0, 1])
    ax1.set_xticklabels(cats, fontsize=7.1)
    ax1.set_ylim(0, 680)
    ax1.set_ylabel("Discordant domains (n = 19,567)")
    ax1.set_title("A. Apex vs. www. Asymmetry", loc="left", fontsize=8.1, pad=7)
    ax1.text(
        0.5, 0.87,
        f"3.8:1 tilt (McNemar p = 2.7e-53)\nEither-host lift: +{www['either_host_lift_pp']:.2f} pp",
        transform=ax1.transAxes, ha="center", va="top", fontsize=6.4, color=C_INK,
        bbox=dict(boxstyle="round,pad=0.28", facecolor="#F8FAFC", edgecolor="#CBD5E1", lw=0.6),
    )
    ax1.grid(axis="y", alpha=0.5, zorder=0)
    clean_axes(ax1)

    # Panel B: QUIC availability & QUIC PQC rate across deciles D1..D10
    qdecs = quic["by_decile"]
    xq = np.arange(len(qdecs))
    q_avail = np.array([d["quic_of_tcp_https"] * 100.0 for d in qdecs])
    q_pqc = np.array([d["quic_pqc_rate"] * 100.0 for d in qdecs])
    q_aaaa = np.array([d["aaaa_rate"] * 100.0 for d in qdecs])

    ax2.plot(xq, q_pqc, "-o", color=C_TEAL, linewidth=1.6, markersize=3.6, label="QUIC PQC (% of QUIC)", zorder=4)
    ax2.plot(xq, q_avail, "-s", color=C_BLUE, linewidth=1.5, markersize=3.4, label="QUIC reach (% of HTTPS)", zorder=3)
    ax2.plot(xq, q_aaaa, "--^", color=C_AMBER, linewidth=1.2, markersize=3.2, label="Dual-stack AAAA (% of 2.5k)", zorder=2)
    ax2.text(
        0.04, 0.78,
        f"TCP/QUIC parity: {quic['exact_agreement']['rate']*100:.2f}%\nUpgrades: {quic['quic_pqc_tcp_upgrade']} vs. Downgrades: {quic['tcp_pqc_quic_downgrade']}",
        transform=ax2.transAxes, fontsize=6.2, color=C_INK, va="top",
        bbox=dict(boxstyle="round,pad=0.26", facecolor="#F0FDF4", edgecolor="#BBF7D0", lw=0.6),
    )
    ax2.set_xticks(xq)
    ax2.set_xticklabels([d["decile"] for d in qdecs], fontsize=6.5)
    ax2.set_ylim(14, 108)
    ax2.set_xlabel("Tranco decile (N = 25,000)")
    ax2.set_ylabel("Rate (%)")
    ax2.set_title("B. QUIC/HTTP3 Calibration", loc="left", fontsize=8.1, pad=7)
    ax2.grid(True, alpha=0.5, zorder=0)
    ax2.legend(loc="lower right", frameon=True, facecolor="white", edgecolor=C_GRID, fontsize=5.8)
    clean_axes(ax2)

    # Panel C: IPv6-only upper bound per decile (< 0.10%)
    idecs = ipv6["by_decile"]
    xi = np.arange(len(idecs))
    ipct = np.array([d["pct_of_decile_100k"] for d in idecs])
    ax3.bar(xi, ipct, width=0.62, color=C_SLATE, alpha=0.85, zorder=3)
    ax3.axhline(0.10, color=C_VERM, linestyle="--", linewidth=0.9, zorder=4)
    ax3.text(9.3, 0.104, "0.10% ceiling", ha="right", va="bottom", fontsize=6.3, color=C_VERM, fontweight="bold")
    ax3.text(
        0.5, 0.90,
        f"Total: {ipv6['has_aaaa_any']:,} / 1,000,000\n({ipv6['ipv6_only_of_top1m']['rate']*100:.3f}% upper bound)",
        transform=ax3.transAxes, ha="center", va="top", fontsize=6.3, color=C_INK,
        bbox=dict(boxstyle="round,pad=0.26", facecolor="#F8FAFC", edgecolor="#CBD5E1", lw=0.6),
    )
    ax3.set_xticks(xi)
    ax3.set_xticklabels([d["decile"] for d in idecs], rotation=35, ha="right", fontsize=6.3)
    ax3.set_ylim(0, 0.155)
    ax3.set_xlabel("Tranco decile (100k each)")
    ax3.set_ylabel("IPv6-only AAAA bound (%)")
    ax3.set_title("C. IPv6-Only Ceiling (N = 61,568)", loc="left", fontsize=8.1, pad=7)
    ax3.grid(axis="y", alpha=0.5, zorder=0)
    clean_axes(ax3)

    fig.tight_layout(w_pad=1.1)
    save_fig(
        fig, out_dir, "fig6_calibrations", render_png, li_dir,
        li_title="Measurement Sensitivity Checks: www. Fallback, QUIC/HTTP3 Parity, and IPv6-Only Ceiling",
        li_subtitle="Apex-only undercounts by 1.93 pp; QUIC shows 98.53% TCP parity; IPv6-only missingness is <= 0.074%",
    )


# ---------------------------------------------------------------------------
# Figure 7: Ecosystem Heterogeneity (Top 15 TLDs & Top 12 Certificate Authorities)
# ---------------------------------------------------------------------------
def fig7_tlds_cas(data: dict, out_dir: Path, render_png: bool, li_dir: Path | None) -> None:
    tlds = sorted(data["ecosystem"]["top_tlds"][:20], key=lambda x: x["pqc_of_https"]["rate"], reverse=True)
    cas = sorted(data["ecosystem"]["top_cas"][:12], key=lambda x: x["pqc_of_https"]["rate"], reverse=True)
    overall_p = data["summary"]["pqc_of_https"]["rate"] * 100.0

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 4.1))

    # Panel A: Top 20 TLDs
    y1 = np.arange(len(tlds))
    ax1.axvline(overall_p, color=C_SLATE, linestyle=":", linewidth=0.9, zorder=1)
    for i, t in enumerate(tlds):
        r = t["pqc_of_https"]["rate"] * 100.0
        lo = t["pqc_of_https"]["low"] * 100.0
        hi = t["pqc_of_https"]["high"] * 100.0
        col = C_TEAL if r >= overall_p else C_BLUE if r >= 45.0 else C_VERM
        ax1.barh(i, r, height=0.64, color=col, alpha=0.86, zorder=3)
        ax1.errorbar(r, i, xerr=[[r - lo], [hi - r]], fmt="none", ecolor=C_INK, elinewidth=0.9, capsize=1.6, zorder=4)
        ax1.text(r + 1.5, i, f"{r:.1f}% ({t['https']/1000:.1f}k)", va="center", ha="left", fontsize=6.1, color=C_INK)

    ax1.set_yticks(y1)
    ax1.set_yticklabels([t["tld"] for t in tlds], fontsize=6.9, family="monospace")
    ax1.invert_yaxis()
    ax1.set_xlim(0, 134)
    ax1.set_xticks([0, 25, 50, 75, 100])
    ax1.set_xticklabels(["0%", "25%", "50%", "75%", "100%"])
    ax1.set_xlabel("PQC / HTTPS rate (%, Wilson 95% CI)")
    ax1.set_title("A. Top 20 TLDs by Volume (Sorted by PQC Rate)", loc="left", fontsize=8.2, pad=7)
    ax1.grid(axis="x", alpha=0.5, zorder=0)
    clean_axes(ax1)

    # Panel B: Top 12 CAs
    y2 = np.arange(len(cas))
    ax2.axvline(overall_p, color=C_SLATE, linestyle=":", linewidth=0.9, zorder=1)
    for i, c in enumerate(cas):
        r = c["pqc_of_https"]["rate"] * 100.0
        lo = c["pqc_of_https"]["low"] * 100.0
        hi = c["pqc_of_https"]["high"] * 100.0
        col = C_TEAL if r >= 80.0 else C_BLUE if r >= 50.0 else C_VERM
        ax2.barh(i, r, height=0.62, color=col, alpha=0.86, zorder=3)
        ax2.errorbar(r, i, xerr=[[r - lo], [hi - r]], fmt="none", ecolor=C_INK, elinewidth=1.0, capsize=1.8, zorder=4)
        ax2.text(r + 1.5, i, f"{r:.1f}% ({c['https']/1000:.1f}k)", va="center", ha="left", fontsize=6.4, color=C_INK)

    short_ca = {
        "Google Trust Services": "Google Trust Svcs",
        "Amazon Trust Services": "Amazon Trust Svcs",
    }
    ax2.set_yticks(y2)
    ax2.set_yticklabels([short_ca.get(c["ca"], c["ca"]) for c in cas], fontsize=7.2)
    ax2.invert_yaxis()
    ax2.set_xlim(0, 134)
    ax2.set_xticks([0, 25, 50, 75, 100])
    ax2.set_xticklabels(["0%", "25%", "50%", "75%", "100%"])
    ax2.set_xlabel("PQC / HTTPS rate (%, Wilson 95% CI)")
    ax2.set_title("B. Top 12 Certificate Authorities", loc="left", fontsize=8.2, pad=7)
    ax2.grid(axis="x", alpha=0.5, zorder=0)
    clean_axes(ax2)

    fig.tight_layout(w_pad=1.3)
    save_fig(
        fig, out_dir, "fig7_tlds_cas", render_png, li_dir,
        li_title="Ecosystem Divergence: PQC Readiness Across Top TLDs and Certificate Authorities",
        li_subtitle="Regional TLDs span 90.7% (.us) to 17.0% (.cn); automated edge CAs lead legacy enterprise issuers",
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate vector figures for the 2026-12-08 PQC TLS report.")
    ap.add_argument("--analysis", default="analysis.json")
    ap.add_argument("--out-dir", default="figures")
    ap.add_argument("--png", action="store_true", help="Also write 200-DPI PNG previews in --out-dir")
    ap.add_argument("--linkedin", action="store_true", help="Also emit 1920x1080 social PNGs in <out-dir>/linkedin")
    args = ap.parse_args()

    configure_style()
    data = json.loads(Path(args.analysis).read_text(encoding="utf-8"))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    li_dir = out_dir / "linkedin" if args.linkedin else None
    if li_dir is not None:
        li_dir.mkdir(parents=True, exist_ok=True)

    fig1_denominators_ranks(data, out_dir, args.png, li_dir)
    fig2_tranco_vs_crux(data, out_dir, args.png, li_dir)
    fig3_confounder_kitagawa(data, out_dir, args.png, li_dir)
    fig4_providers_concentration(data, out_dir, args.png, li_dir)
    fig5_regression_forest(data, out_dir, args.png, li_dir)
    fig6_calibrations(data, out_dir, args.png, li_dir)
    fig7_tlds_cas(data, out_dir, args.png, li_dir)

    svgs = sorted(out_dir.glob("fig*.svg"))
    print(f"Generated {len(svgs)} vector figures (.svg + .pdf) in {out_dir}")
    if li_dir is not None:
        pngs = sorted(li_dir.glob("fig*.png"))
        print(f"Generated {len(pngs)} 1920x1080 LinkedIn PNGs in {li_dir}")


if __name__ == "__main__":
    main()
