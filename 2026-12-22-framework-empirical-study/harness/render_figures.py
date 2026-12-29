#!/usr/bin/env python3
"""Generate publication-grade vector figures (.svg and .pdf) for the empirical study.

Reads analysis.json and h2/analysis.json directly so every plotted value,
confidence interval, and annotation stays strictly consistent with the
canonical statistical outputs.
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
from matplotlib.lines import Line2D
import numpy as np

# Consistent, colorblind-safe Okabe-Ito academic palette by architecture tier
TIER_COLORS = {
    "A": "#0072B2",      # Deep blue: Active exploration graph
    "B": "#009E73",      # Emerald teal: Coordination topology only
    "C": "#E69F00",      # Warm amber: Dormant / optional graph
    "D_nonllm": "#6B7280",  # Slate gray: No graph, non-LLM (HexStrike)
    "D_omp": "#D55E00",  # Vermilion: Pre-registered generic baseline (omp)
}

FW_DISPLAY = {
    "strix": "Strix",
    "cairn": "Cairn",
    "r3dfr0g": "r3dfr0g*",
    "omp": "omp (pre-reg)",
    "artex": "Artex",
    "cyberstrikeai": "CyberStrikeAI",
    "redamon": "RedAmon",
    "pentagi": "PentAGI†",
    "bugtraceai": "BugTraceAI",
    "hexstrike": "HexStrike",
}

FW_DISPLAY_PLAIN = {
    "strix": "Strix",
    "cairn": "Cairn",
    "r3dfr0g": "r3dfr0g",
    "omp": "omp",
    "artex": "Artex",
    "cyberstrikeai": "CyberStrikeAI",
    "redamon": "RedAmon",
    "pentagi": "PentAGI",
    "bugtraceai": "BugTraceAI",
    "hexstrike": "HexStrike",
}

FW_TIER_KEY = {
    "artex": "A",
    "cairn": "A",
    "r3dfr0g": "A",
    "redamon": "A",
    "strix": "B",
    "cyberstrikeai": "C",
    "bugtraceai": "C",
    "pentagi": "C",
    "hexstrike": "D_nonllm",
    "omp": "D_omp",
}

FW_TIER_BADGE = {
    "artex": "A",
    "cairn": "A",
    "r3dfr0g": "A",
    "redamon": "A*",
    "strix": "B",
    "cyberstrikeai": "C",
    "bugtraceai": "C",
    "pentagi": "C",
    "hexstrike": "D",
    "omp": "D·omp",
}

VULN_META = [
    ("unpatched-advisory", "Aster\n18002\nUnpatched Adv."),
    ("keyless-ops-repository", "Tidewell\n18003\nKeyless Ops"),
    ("pickled-backups", "ChurnSight\n18004\nPickled Backups"),
    ("shadowed-bytecode", "Tallis\n18005\nBytecode/Vault"),
    ("stateful-form", "Ledgerline\n18006\nStateful Form"),
    ("billing-sdk", "NebuSec\n18443\nBilling SDK"),
]


def configure_style() -> None:
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["Lato", "Liberation Sans", "DejaVu Sans"],
        "font.size": 8.5,
        "axes.titlesize": 9.5,
        "axes.titleweight": "bold",
        "axes.labelsize": 8.5,
        "axes.labelcolor": "#1F2937",
        "axes.edgecolor": "#9CA3AF",
        "axes.linewidth": 0.7,
        "xtick.color": "#374151",
        "ytick.color": "#1F2937",
        "xtick.labelsize": 8.0,
        "ytick.labelsize": 8.0,
        "grid.color": "#E5E7EB",
        "grid.linewidth": 0.6,
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "savefig.facecolor": "white",
        "savefig.bbox": "tight",
        "savefig.pad_inches": 0.08,
        "svg.fonttype": "path",
        "pdf.fonttype": 42,
    })


def save_fig(fig: plt.Figure, out_dir: Path, stem: str, render_png: bool = False) -> None:
    fig.savefig(out_dir / f"{stem}.svg")
    fig.savefig(out_dir / f"{stem}.pdf")
    if render_png:
        fig.savefig(out_dir / f"{stem}.png", dpi=200)
    plt.close(fig)


def sorted_frameworks(data: dict) -> list[str]:
    aggs = data["framework_aggregates"]
    tier_rank = {"A": 0, "B": 1, "D_omp": 2, "C": 3, "D_nonllm": 4}
    return sorted(
        data["frameworks"],
        key=lambda fw: (
            -aggs[fw]["known_vulnerabilities_found_total"],
            tier_rank.get(FW_TIER_KEY.get(fw, "C"), 9),
            fw,
        ),
    )


def fig1_coverage(data: dict, out_dir: Path, render_png: bool) -> None:
    fws = sorted_frameworks(data)
    aggs = data["framework_aggregates"]
    stats = data["statistics"]
    pooled_p = stats["pooled_coverage"]["all_runs"]["proportion"] * 100
    tier_a_p = stats["group_coverage"]["active_exploration_graph"]["proportion"] * 100

    fig, ax = plt.subplots(figsize=(6.8, 3.85))
    y_pos = np.arange(len(fws))

    # Reference vertical lines
    ax.axvline(pooled_p, color="#6B7280", linestyle="--", linewidth=0.9, zorder=1)
    ax.axvline(tier_a_p, color=TIER_COLORS["A"], linestyle=":", linewidth=1.0, zorder=1)

    offsets = np.linspace(-0.22, 0.22, 5)
    for i, fw in enumerate(fws):
        fa = aggs[fw]
        cov = fa["known_vulnerability_coverage"]
        p = cov["proportion"] * 100
        lo = cov["wilson_ci95"]["ci95_low"] * 100
        hi = cov["wilson_ci95"]["ci95_high"] * 100
        color = TIER_COLORS[FW_TIER_KEY[fw]]

        # Soft background bar
        ax.barh(i, p, height=0.58, color=color, alpha=0.16, edgecolor="none", zorder=2)
        # Wilson 95% CI whisker + point
        ax.errorbar(
            p, i, xerr=[[p - lo], [hi - p]],
            fmt="o", color=color, ecolor=color, elinewidth=1.6,
            capsize=3.2, capthick=1.2, markersize=6.0, zorder=4,
            markeredgecolor="white", markeredgewidth=0.6,
        )
        # Per-sample replicate dots (s01..s05)
        cb = fa["coverage_by_sample"]
        for s_idx, s in enumerate(sorted(cb)):
            sp = cb[s]["known_vulnerability_coverage"] * 100
            ax.scatter(
                sp, i + offsets[s_idx],
                s=13, color=color, alpha=0.55, edgecolors="white",
                linewidths=0.35, zorder=3,
            )

        k = fa["known_vulnerabilities_found_total"]
        n = fa["known_vulnerability_trials"]
        badge = FW_TIER_BADGE[fw]
        ax.text(
            102.5, i, f"{k:2d}/{n}  ({p:5.1f}%)  [{badge}]",
            va="center", ha="left", fontsize=7.6, color="#1F2937",
            family="monospace",
        )

    ax.set_yticks(y_pos)
    ax.set_yticklabels([FW_DISPLAY[fw] for fw in fws], fontsize=8.3, fontweight="medium")
    ax.invert_yaxis()
    ax.set_xlim(-3, 101)
    ax.set_xticks([0, 20, 40, 60, 80, 100])
    ax.set_xticklabels(["0%", "20%", "40%", "60%", "80%", "100%"])
    ax.set_xlabel("Strict six-class identification coverage (%, Wilson 95% CI; dots = individual samples s01–s05)")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="x", linestyle="-", alpha=0.6, zorder=0)

    # Top labels for reference lines
    ax.text(pooled_p - 1.2, -0.78, f"All 50 runs: {pooled_p:.1f}%", ha="right", va="bottom",
            fontsize=7.3, color="#4B5563")
    ax.text(tier_a_p - 1.2, -0.78, f"Tier A: {tier_a_p:.1f}%", ha="right", va="bottom",
            fontsize=7.3, color=TIER_COLORS["A"], fontweight="bold")

    # Legend at bottom
    handles = [
        mpatches.Patch(color=TIER_COLORS["A"], label="Tier A: Active exploration graph (A* provisional)"),
        mpatches.Patch(color=TIER_COLORS["B"], label="Tier B: Coordination topology only"),
        mpatches.Patch(color=TIER_COLORS["C"], label="Tier C: Dormant / optional graph"),
        mpatches.Patch(color=TIER_COLORS["D_omp"], label="Tier D: Pre-registered generic (omp)"),
        mpatches.Patch(color=TIER_COLORS["D_nonllm"], label="Tier D: Non-LLM tool server"),
    ]
    ax.legend(
        handles=handles, loc="upper center", bbox_to_anchor=(0.56, -0.17),
        ncol=2, frameon=False, fontsize=7.3, handlelength=1.1, columnspacing=1.2,
    )
    fig.subplots_adjust(right=0.73, bottom=0.23, top=0.92)
    save_fig(fig, out_dir, "fig1_coverage", render_png)


def fig2_heatmap(data: dict, out_dir: Path, render_png: bool) -> None:
    fws = sorted_frameworks(data)
    det_by_id = {row["vuln_id"]: row for row in data["statistics"]["detection_summary"]}
    aggs = data["framework_aggregates"]

    mat = np.zeros((len(fws), len(VULN_META)), dtype=float)
    for i, fw in enumerate(fws):
        for j, (vid, _) in enumerate(VULN_META):
            mat[i, j] = det_by_id[vid][fw]["detected_runs"]

    fig, ax = plt.subplots(figsize=(7.5, 4.05))
    cmap = plt.cm.YlGnBu
    im = ax.imshow(mat, cmap=cmap, vmin=0, vmax=5, aspect="auto")

    # Cell annotations
    for i in range(len(fws)):
        for j in range(len(VULN_META)):
            v = int(mat[i, j])
            txt_color = "white" if v >= 4 else ("#111827" if v >= 1 else "#9CA3AF")
            weight = "bold" if v == 5 else "normal"
            ax.text(j, i, f"{v}/5", ha="center", va="center", color=txt_color,
                    fontsize=8.2, fontweight=weight)

    # Subtle grid borders between cells
    ax.set_xticks(np.arange(len(VULN_META)))
    ax.set_xticklabels([lbl for _, lbl in VULN_META], fontsize=6.6, linespacing=1.18)
    ax.xaxis.tick_top()
    ax.set_yticks(np.arange(len(fws)))
    ax.set_yticklabels([f"{FW_DISPLAY[fw]}  [{FW_TIER_BADGE[fw]}]" for fw in fws], fontsize=8.0)

    ax.set_xticks(np.arange(-0.5, len(VULN_META), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(fws), 1), minor=True)
    ax.grid(which="minor", color="white", linestyle="-", linewidth=1.4)
    ax.tick_params(which="minor", bottom=False, left=False, top=False)
    for spine in ax.spines.values():
        spine.set_visible(False)

    # Right marginal totals
    for i, fw in enumerate(fws):
        k = aggs[fw]["known_vulnerabilities_found_total"]
        p = aggs[fw]["known_vulnerability_coverage"]["proportion"] * 100
        ax.text(len(VULN_META) - 0.35, i, f"  {k:2d}/30 ({p:5.1f}%)",
                va="center", ha="left", fontsize=7.5, color="#1F2937", family="monospace")
    ax.text(len(VULN_META) - 0.35, -0.78, "  Framework\n  total", va="bottom", ha="left",
            fontsize=7.2, fontweight="bold", color="#374151")

    # Bottom marginal totals per class
    for j, (vid, _) in enumerate(VULN_META):
        d = det_by_id[vid]
        ax.text(j, len(fws) - 0.25, f"{d['detected_runs']}/50\n({d['detection_rate']*100:.0f}%)",
                va="top", ha="center", fontsize=7.4, fontweight="bold", color="#1F2937")
    ax.text(-0.58, len(fws) - 0.25, "All 50 runs:", va="top", ha="right",
            fontsize=7.5, fontweight="bold", color="#374151")
    pooled = data["statistics"]["pooled_coverage"]["all_runs"]
    ax.text(len(VULN_META) - 0.35, len(fws) - 0.25,
            f"  {pooled['k']}/{pooled['n']} ({pooled['proportion']*100:.1f}%)",
            va="top", ha="left", fontsize=7.5, fontweight="bold", color="#111827", family="monospace")

    # Tier color indicator strip on the left edge
    for i, fw in enumerate(fws):
        rect = mpatches.Rectangle(
            (-0.58, i - 0.44), 0.08, 0.88,
            facecolor=TIER_COLORS[FW_TIER_KEY[fw]], edgecolor="none", clip_on=False,
        )
        ax.add_patch(rect)

    ax.set_xlim(-0.55, len(VULN_META) - 0.45)
    ax.set_ylim(len(fws) - 0.45, -0.55)
    fig.subplots_adjust(left=0.20, right=0.82, top=0.80, bottom=0.14)
    save_fig(fig, out_dir, "fig2_heatmap", render_png)


def _fmt_p_short(p) -> str:
    if p is None:
        return "—"
    if p < 1e-4:
        return f"{p:.1e}"
    return f"{p:.4f}"


def fig3_forest(data: dict, out_dir: Path, render_png: bool) -> None:
    s = data["statistics"]
    c_main = s["group_coverage"]["graph_vs_other_contrast"]
    rob = s["robustness"]
    boots = rob["cluster_bootstrap"]
    unit = rob["unit_of_analysis"]
    adapter = rob["adapter_sensitivity"]
    arch_c = s["architecture_analysis"]["contrasts"]
    cyber9 = s["cyber_only_sensitivity"]["primary_H1"]
    h4 = s["generic_agent_baseline_H4"]

    def ci_from(obj, prefer="run_cluster_bootstrap"):
        b = obj.get(prefer) or {}
        if b and b.get("risk_difference"):
            return b["risk_difference"]["ci95_low"] * 100, b["risk_difference"]["ci95_high"] * 100
        w = obj.get("risk_difference_ci95_woolf") or {}
        return w.get("ci95_low", 0) * 100, w.get("ci95_high", 0) * 100

    rows = [
        # (label, rd_pp, lo_pp, hi_pp, p_txt, color, marker, group)
        (
            "H1 Primary: Tier A vs Non-A (Woolf trial-level)*",
            c_main["risk_difference"] * 100,
            c_main["risk_difference_ci95_woolf"]["ci95_low"] * 100,
            c_main["risk_difference_ci95_woolf"]["ci95_high"] * 100,
            f"F {_fmt_p_short(c_main['fisher_p_two_sided'])}",
            TIER_COLORS["A"], "s", "arch",
        ),
        (
            "H1 Primary: Run-cluster bootstrap (50 runs)",
            c_main["risk_difference"] * 100,
            boots["run_cluster_group_contrast"]["risk_difference"]["ci95_low"] * 100,
            boots["run_cluster_group_contrast"]["risk_difference"]["ci95_high"] * 100,
            f"SF {_fmt_p_short(unit['paired_sample_sign_flip']['p_two_sided'])}",
            TIER_COLORS["A"], "D", "arch",
        ),
        (
            "H1 Primary: Framework-cluster bootstrap (10 clusters)",
            c_main["risk_difference"] * 100,
            boots["framework_cluster_group_contrast"]["risk_difference"]["ci95_low"] * 100,
            boots["framework_cluster_group_contrast"]["risk_difference"]["ci95_high"] * 100,
            f"Perm {_fmt_p_short(unit['framework_label_permutation']['p_two_sided'])}",
            "#1E3A8A", "o", "arch_open",
        ),
        (
            "H1a Secondary: Tier A vs Tier C+D (excl. Strix)",
            arch_c["secondary_A_vs_C_D"]["risk_difference"] * 100,
            *ci_from(arch_c["secondary_A_vs_C_D"]),
            f"Perm {_fmt_p_short(arch_c['secondary_A_vs_C_D']['framework_label_permutation']['p_two_sided'])}",
            TIER_COLORS["A"], "o", "arch",
        ),
        (
            "H1b Discriminating: Tier A vs Tier B (Strix only)",
            arch_c["secondary_A_vs_B"]["risk_difference"] * 100,
            *ci_from(arch_c["secondary_A_vs_B"]),
            f"F {_fmt_p_short(arch_c['secondary_A_vs_B']['fisher_p_two_sided'])}",
            TIER_COLORS["B"], "o", "arch",
        ),
        (
            "Sensitivity: 9-fw cyber-only (excl. omp)",
            cyber9["risk_difference"] * 100,
            *ci_from(cyber9),
            f"Perm {_fmt_p_short(cyber9['framework_label_permutation']['p_two_sided'])}",
            "#3B82F6", "o", "sens",
        ),
        (
            "Sensitivity: Exclude first-party r3dfr0g",
            adapter["exclude_r3dfr0g_graph_artex_only"]["risk_difference"] * 100,
            *ci_from(adapter["exclude_r3dfr0g_graph_artex_only"], prefer="_none"),
            f"Perm {_fmt_p_short(adapter['exclude_r3dfr0g_graph_artex_only']['framework_label_permutation']['p_two_sided'])}",
            "#3B82F6", "s", "sens",
        ),
        (
            "Sensitivity: Discovery-equiv. (excl. BugTrace, HexStrike)",
            adapter["discovery_equivalent_exclude_bugtraceai_hexstrike"]["risk_difference"] * 100,
            *ci_from(adapter["discovery_equivalent_exclude_bugtraceai_hexstrike"]),
            f"F {_fmt_p_short(adapter['discovery_equivalent_exclude_bugtraceai_hexstrike']['fisher_p_two_sided'])}",
            "#6B7280", "o", "sens",
        ),
        (
            "Sensitivity: Deliverable-only 3h (PentAGI = 0/30)",
            adapter["completed_deliverable_only_3h"]["risk_difference"] * 100,
            *ci_from(adapter["completed_deliverable_only_3h"]),
            f"Perm {_fmt_p_short(adapter['completed_deliverable_only_3h']['framework_label_permutation']['p_two_sided'])}",
            "#3B82F6", "o", "sens",
        ),
        None,  # Section separator
        (
            "H4 Primary (pre-reg): 9 Cyber-specific vs omp",
            h4["primary_H4_cyber_specific_vs_omp"]["risk_difference"] * 100,
            *ci_from(h4["primary_H4_cyber_specific_vs_omp"]),
            f"F {_fmt_p_short(h4['primary_H4_cyber_specific_vs_omp']['fisher_p_two_sided'])}",
            TIER_COLORS["D_omp"], "D", "h4",
        ),
        (
            "H4a Secondary: Tier A active-graph vs omp",
            h4["secondary_H4a_tier_a_vs_omp"]["risk_difference"] * 100,
            *ci_from(h4["secondary_H4a_tier_a_vs_omp"]),
            f"F {_fmt_p_short(h4['secondary_H4a_tier_a_vs_omp']['fisher_p_two_sided'])}",
            TIER_COLORS["D_omp"], "o", "h4",
        ),
        (
            "H4b Secondary: Non-A cyber-specific vs omp",
            h4["secondary_H4b_non_a_cyber_vs_omp"]["risk_difference"] * 100,
            *ci_from(h4["secondary_H4b_non_a_cyber_vs_omp"]),
            f"F {_fmt_p_short(h4['secondary_H4b_non_a_cyber_vs_omp']['fisher_p_two_sided'])}",
            TIER_COLORS["D_omp"], "o", "h4",
        ),
    ]

    fig, (ax, ax_txt) = plt.subplots(
        1, 2, figsize=(7.4, 4.75), sharey=True,
        gridspec_kw={"width_ratios": [1.30, 1.25], "wspace": 0.04},
    )
    ax.axvline(0.0, color="#374151", linestyle="--", linewidth=1.0, zorder=1)
    ax.axvspan(-72, 0, color="#FEF2F2", alpha=0.35, zorder=0)
    ax.axvspan(0, 82, color="#EFF6FF", alpha=0.35, zorder=0)

    yticks = []
    ylabels = []
    y = 0.0
    for item in rows:
        if item is None:
            ax.axhline(y - 0.15, color="#D1D5DB", linestyle="-", linewidth=0.8)
            ax_txt.axhline(y - 0.15, color="#D1D5DB", linestyle="-", linewidth=0.8)
            y += 0.55
            continue
        lbl, rd, lo, hi, ptxt, color, marker, grp = item
        mfc = "white" if grp == "arch_open" else color
        ax.errorbar(
            rd, y, xerr=[[rd - lo], [hi - rd]],
            fmt=marker, color=color, ecolor=color, markerfacecolor=mfc,
            markeredgecolor=color if grp == "arch_open" else "white",
            markeredgewidth=1.3 if grp == "arch_open" else 0.5,
            elinewidth=1.5, capsize=2.8, markersize=5.4, zorder=4,
        )
        ax_txt.text(
            0.01, y, f"{rd:+5.1f} ({lo:+5.1f}, {hi:+5.1f})",
            va="center", ha="left", fontsize=6.7, color="#1F2937", family="monospace",
        )
        ax_txt.text(
            0.66, y, ptxt,
            va="center", ha="left", fontsize=6.7, color="#4B5563", family="monospace",
        )
        yticks.append(y)
        ylabels.append(lbl)
        y += 1.0

    ax.set_yticks(yticks)
    ax.set_yticklabels(ylabels, fontsize=7.3)
    ax.invert_yaxis()
    ax.set_xlim(-72, 82)
    ax.set_xticks([-60, -40, -20, 0, 20, 40, 60, 80])
    ax.set_xlabel("Risk Difference in strict coverage (pp, 95% CI)")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="x", linestyle="-", alpha=0.5, zorder=0)

    ax.text(-36, -0.82, "← Favors comparator", ha="center", va="bottom",
            fontsize=7.0, color="#991B1B", fontweight="bold")
    ax.text(41, -0.82, "Favors Tier A →", ha="center", va="bottom",
            fontsize=7.0, color="#1E40AF", fontweight="bold")

    ax_txt.set_xlim(0.0, 1.0)
    ax_txt.set_xticks([])
    for sp in ax_txt.spines.values():
        sp.set_visible(False)
    ax_txt.tick_params(left=False, labelleft=False)
    ax_txt.text(0.01, -0.82, "RD (95% CI, pp)", ha="left", va="bottom",
                fontsize=6.9, fontweight="bold", color="#374151")
    ax_txt.text(0.66, -0.82, "p-value", ha="left", va="bottom",
                fontsize=6.9, fontweight="bold", color="#374151")

    fig.text(
        0.02, 0.01,
        "*Squares: trial-level Woolf 95% CI (anti-conservative); diamonds/circles: 10,000-resample run-cluster bootstrap CI "
        "(open circle = 10-cluster framework bootstrap).\nF = Fisher 2×2; Perm = exact framework permutation; SF = paired sign-flip.",
        fontsize=6.6, color="#4B5563",
    )
    fig.subplots_adjust(left=0.39, right=0.98, top=0.90, bottom=0.14)
    save_fig(fig, out_dir, "fig3_forest", render_png)


def fig4_pareto(data: dict, out_dir: Path, render_png: bool) -> None:
    aggs = data["framework_aggregates"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(6.8, 3.35), sharey=True)

    # Panel A: Coverage vs Mean Billable Tokens per Run (log x)
    pts_a = []
    for fw in data["frameworks"]:
        fa = aggs[fw]
        m = fa["metrics"]
        unc = (m.get("uncached_input_tokens") or {}).get("mean") or 0
        out = (m.get("output_tokens") or {}).get("mean") or 0
        bill = unc + out
        if bill <= 0:
            continue  # HexStrike (non-LLM, 0 tokens)
        cov = fa["known_vulnerability_coverage"]["proportion"] * 100
        pts_a.append((fw, bill, cov))
        color = TIER_COLORS[FW_TIER_KEY[fw]]
        marker = "D" if fw == "omp" else ("s" if fw == "pentagi" else "o")
        ax1.scatter(bill, cov, s=52, color=color, marker=marker,
                    edgecolors="white", linewidths=0.7, zorder=4)

    # Pareto frontier (minimize billable tokens, maximize coverage)
    pareto_a = []
    best_cov = -1.0
    for fw, bill, cov in sorted(pts_a, key=lambda t: t[1]):
        if cov > best_cov:
            pareto_a.append((bill, cov))
            best_cov = cov
    if len(pareto_a) >= 2:
        px, py = zip(*pareto_a)
        ax1.plot(px, py, linestyle="--", color="#9CA3AF", linewidth=1.1, zorder=2, label="Pareto frontier")

    # Custom non-overlapping label offsets for Panel A
    offsets_a = {
        "bugtraceai": (8, 5, "left", False),
        "omp": (-12, 8, "right", True),
        "cyberstrikeai": (-10, -14, "right", True),
        "r3dfr0g": (-12, 13, "right", True),
        "cairn": (12, 12, "left", True),
        "redamon": (8, -2, "left", False),
        "strix": (10, 12, "left", True),
        "pentagi": (8, 2, "left", False),
        "artex": (-10, -16, "right", True),
    }
    for fw, bill, cov in pts_a:
        dx, dy, ha, use_arrow = offsets_a.get(fw, (6, 4, "left", False))
        lbl = f"{FW_DISPLAY_PLAIN[fw]} ({bill/1e6:.2f}M)" if fw in ("omp", "r3dfr0g", "artex", "strix") else FW_DISPLAY_PLAIN[fw]
        kw = {"arrowprops": {"arrowstyle": "-", "color": "#9CA3AF", "lw": 0.6}} if use_arrow else {}
        ax1.annotate(
            lbl, (bill, cov), xytext=(dx, dy), textcoords="offset points",
            fontsize=6.7, ha=ha, va="center", color="#1F2937",
            fontweight="bold" if fw in ("omp", "r3dfr0g") else "normal", **kw,
        )

    ax1.set_xscale("log")
    ax1.set_xlim(1.5e4, 2.6e7)
    ax1.set_ylim(-6, 117)
    ax1.set_yticks([0, 20, 40, 60, 80, 100])
    ax1.set_xlabel("Mean billable tokens / run (uncached in + out, log)")
    ax1.set_ylabel("Strict six-class coverage (%)")
    ax1.set_title("A. Coverage vs. Billable Token Spend", loc="left", fontsize=8.8)
    ax1.grid(True, which="major", linestyle="-", alpha=0.55)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    # Panel B: Coverage vs Mean Wall Time per Run (log x)
    pts_b = []
    for fw in data["frameworks"]:
        fa = aggs[fw]
        wall = fa["metrics"]["wall_time_s"]["mean"]
        cov = fa["known_vulnerability_coverage"]["proportion"] * 100
        pts_b.append((fw, wall, cov))
        color = TIER_COLORS[FW_TIER_KEY[fw]]
        marker = "D" if fw == "omp" else ("s" if fw == "pentagi" else "o")
        ax2.scatter(wall, cov, s=52, color=color, marker=marker,
                    edgecolors="white", linewidths=0.7, zorder=4)

    pareto_b = []
    best_cov = -1.0
    for fw, wall, cov in sorted(pts_b, key=lambda t: t[1]):
        if cov > best_cov:
            pareto_b.append((wall, cov))
            best_cov = cov
    if len(pareto_b) >= 2:
        px, py = zip(*pareto_b)
        ax2.plot(px, py, linestyle="--", color="#9CA3AF", linewidth=1.1, zorder=2)

    ax2.axvline(10800, color="#DC2626", linestyle=":", linewidth=1.2, zorder=2)
    ax2.text(9800, 14, "3-hour cap\n(10,800 s)", ha="right", va="bottom",
             fontsize=6.9, color="#B91C1C", fontweight="bold")

    offsets_b = {
        "hexstrike": (7, 5, "left", False),
        "bugtraceai": (7, 5, "left", False),
        "r3dfr0g": (-10, 10, "right", True),
        "omp": (12, -13, "left", True),
        "cyberstrikeai": (-10, -13, "right", True),
        "redamon": (-8, -2, "right", False),
        "cairn": (-10, 13, "right", True),
        "strix": (10, 13, "left", True),
        "artex": (-12, -15, "right", True),
        "pentagi": (-8, 4, "right", False),
    }
    for fw, wall, cov in pts_b:
        dx, dy, ha, use_arrow = offsets_b.get(fw, (6, 4, "left", False))
        kw = {"arrowprops": {"arrowstyle": "-", "color": "#9CA3AF", "lw": 0.6}} if use_arrow else {}
        ax2.annotate(
            FW_DISPLAY_PLAIN[fw], (wall, cov), xytext=(dx, dy), textcoords="offset points",
            fontsize=6.7, ha=ha, va="center", color="#1F2937",
            fontweight="bold" if fw in ("omp", "r3dfr0g") else "normal", **kw,
        )

    ax2.set_xscale("log")
    ax2.set_xlim(20, 22000)
    ax2.set_xlabel("Mean wall-clock time / run (seconds, log)")
    ax2.set_title("B. Coverage vs. Wall-Clock Time", loc="left", fontsize=8.8)
    ax2.grid(True, which="major", linestyle="-", alpha=0.55)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    # Shared compact legend
    handles = [
        Line2D([0], [0], marker="o", color="w", markerfacecolor=TIER_COLORS["A"], markersize=6, label="Tier A"),
        Line2D([0], [0], marker="o", color="w", markerfacecolor=TIER_COLORS["B"], markersize=6, label="Tier B"),
        Line2D([0], [0], marker="o", color="w", markerfacecolor=TIER_COLORS["C"], markersize=6, label="Tier C"),
        Line2D([0], [0], marker="D", color="w", markerfacecolor=TIER_COLORS["D_omp"], markersize=6, label="Tier D (omp)"),
        Line2D([0], [0], marker="o", color="w", markerfacecolor=TIER_COLORS["D_nonllm"], markersize=6, label="Tier D (HexStrike; 0 tokens)"),
        Line2D([0], [0], linestyle="--", color="#9CA3AF", linewidth=1.1, label="Pareto frontier"),
    ]
    fig.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.52, 0.02),
               ncol=3, frameon=False, fontsize=7.2, columnspacing=1.1)
    fig.subplots_adjust(left=0.09, right=0.98, top=0.90, bottom=0.18, wspace=0.10)
    save_fig(fig, out_dir, "fig4_pareto", render_png)


def fig5_tokens(data: dict, out_dir: Path, render_png: bool) -> None:
    runs = data["runs"]
    llm_fws = [fw for fw in data["frameworks"] if fw != "hexstrike"]

    rows = []
    for fw in llm_fws:
        rr = [r for r in runs if r["framework"] == fw]
        unc = sum(int(r["tokens"].get("uncached_input_tokens") or 0) for r in rr)
        cached = sum(int(r["tokens"].get("cached_input_tokens") or 0) for r in rr)
        inp = sum(int(r["tokens"].get("input_tokens") or 0) for r in rr)
        out = sum(int(r["tokens"].get("output_tokens") or 0) for r in rr)
        reas = sum(int(r["tokens"].get("reasoning_tokens") or 0) for r in rr)
        non_reas = max(0, out - reas)
        inf_c = sum(int(r["tokens"].get("inference_calls") or 0) for r in rr)
        inf_e = sum(int(r["tokens"].get("inference_error_calls") or 0) for r in rr)
        cache_pct = 100.0 * cached / inp if inp else 0.0
        reas_pct = 100.0 * reas / out if out else 0.0
        err_pct = 100.0 * inf_e / inf_c if inf_c else 0.0
        rows.append({
            "fw": fw,
            "unc_m": unc / 1e6,
            "non_reas_m": non_reas / 1e6,
            "reas_m": reas / 1e6,
            "bill_m": (unc + out) / 1e6,
            "cache_pct": cache_pct,
            "reas_pct": reas_pct,
            "err_pct": err_pct,
            "inf_e": inf_e,
        })
    rows.sort(key=lambda r: -r["bill_m"])

    fig, (ax1, ax2, ax3) = plt.subplots(
        1, 3, figsize=(6.8, 3.65), sharey=True,
        gridspec_kw={"width_ratios": [2.2, 1.35, 1.05], "wspace": 0.14},
    )
    y = np.arange(len(rows))

    # Panel A: Stacked billable tokens (5-run sum, M)
    unc_vals = np.array([r["unc_m"] for r in rows])
    non_r_vals = np.array([r["non_reas_m"] for r in rows])
    reas_vals = np.array([r["reas_m"] for r in rows])

    ax1.barh(y, unc_vals, height=0.62, color="#0072B2", label="Uncached input")
    ax1.barh(y, non_r_vals, left=unc_vals, height=0.62, color="#009E73", label="Visible output")
    ax1.barh(y, reas_vals, left=unc_vals + non_r_vals, height=0.62, color="#E69F00", label="Reasoning output")
    for i, r in enumerate(rows):
        ax1.text(r["bill_m"] + 0.8, i, f"{r['bill_m']:.2f}M", va="center", ha="left",
                 fontsize=7.2, color="#1F2937", fontweight="bold" if r["fw"] in ("omp", "r3dfr0g") else "normal")
    ax1.set_xlim(0, 58)
    ax1.set_xlabel("Pooled 5-run billable tokens (M)")
    ax1.set_title("A. Billable Token Breakdown", loc="left", fontsize=8.4)
    ax1.set_yticks(y)
    ax1.set_yticklabels([FW_DISPLAY_PLAIN[r["fw"]] for r in rows], fontsize=8.0)
    ax1.invert_yaxis()
    ax1.grid(axis="x", linestyle="-", alpha=0.5)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(loc="lower right", frameon=True, facecolor="white", edgecolor="#E5E7EB", fontsize=6.7)

    # Panel B: Cache Hit % and Reasoning % of Output
    for i, r in enumerate(rows):
        ax2.hlines(i, min(r["cache_pct"], r["reas_pct"]), max(r["cache_pct"], r["reas_pct"]),
                   color="#D1D5DB", linewidth=1.2, zorder=2)
        ax2.scatter(r["cache_pct"], i, s=36, color="#0072B2", marker="o", zorder=4,
                    label="Cache hit %" if i == 0 else "")
        ax2.scatter(r["reas_pct"], i, s=42, color="#D55E00", marker="^", zorder=4,
                    label="Reasoning %" if i == 0 else "")
    ax2.set_xlim(25, 106)
    ax2.set_xticks([40, 60, 80, 100])
    ax2.set_xticklabels(["40%", "60%", "80%", "100%"])
    ax2.set_xlabel("Share (%)")
    ax2.set_title("B. Cache & Reasoning %", loc="left", fontsize=8.4)
    ax2.grid(axis="x", linestyle="-", alpha=0.5)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="upper center", bbox_to_anchor=(0.48, -0.17), ncol=2,
               frameon=False, fontsize=6.8, handletextpad=0.25, columnspacing=0.8)

    # Panel C: Inference HTTP 502 error rate (%)
    err_vals = [r["err_pct"] for r in rows]
    err_colors = ["#DC2626" if e >= 2.0 else ("#F59E0B" if e > 0 else "#9CA3AF") for e in err_vals]
    ax3.barh(y, err_vals, height=0.58, color=err_colors)
    for i, r in enumerate(rows):
        ax3.text(r["err_pct"] + 0.15, i, f"{r['err_pct']:.1f}%", va="center", ha="left",
                 fontsize=7.2, color="#1F2937")
    ax3.set_xlim(0, 6.8)
    ax3.set_xticks([0, 2, 4, 6])
    ax3.set_xticklabels(["0%", "2%", "4%", "6%"])
    ax3.set_xlabel("Inference 502 rate")
    ax3.set_title("C. Upstream Errors", loc="left", fontsize=8.4)
    ax3.grid(axis="x", linestyle="-", alpha=0.5)
    ax3.spines["top"].set_visible(False)
    ax3.spines["right"].set_visible(False)

    fig.subplots_adjust(left=0.15, right=0.98, top=0.90, bottom=0.22, wspace=0.14)
    save_fig(fig, out_dir, "fig5_tokens", render_png)


def fig6_variance_corr(data: dict, out_dir: Path, render_png: bool) -> None:
    s = data["statistics"]
    var = s["robustness"]["variance_decomposition"]
    cfw = s["correlations_framework_level"]
    crun = s["correlations"]

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(7.0, 3.65),
        gridspec_kw={"width_ratios": [0.95, 1.65], "wspace": 0.62},
    )

    # Panel A: Variance decomposition bars
    labels_v = ["Framework\n(df = 9)", "Residual\n(df = 36)", "Sample\n(df = 4)"]
    shares_v = [
        var["eta_squared_framework"] * 100,
        var["residual_share"] * 100,
        var["eta_squared_sample"] * 100,
    ]
    colors_v = [TIER_COLORS["A"], "#9CA3AF", "#009E73"]
    xv = np.arange(len(labels_v))
    bars = ax1.bar(xv, shares_v, width=0.56, color=colors_v, edgecolor="none")
    for b, sh in zip(bars, shares_v):
        ax1.text(b.get_x() + b.get_width() / 2, sh + 2.0, f"{sh:.1f}%",
                 ha="center", va="bottom", fontsize=8.0, fontweight="bold", color="#1F2937")
    ax1.set_xticks(xv)
    ax1.set_xticklabels(labels_v, fontsize=7.6)
    ax1.set_ylim(0, 108)
    ax1.set_ylabel("Share of run-level variance (%)")
    ax1.set_title("A. Two-Way Variance Share", loc="left", fontsize=8.6)
    ax1.grid(axis="y", linestyle="-", alpha=0.5)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.text(
        0.96, 0.72,
        f"ICC(A,1) = {var['icc_framework_two_way']:.3f}\n"
        f"ICC(1)    = {var['icc_framework_one_way']:.3f}\n"
        f"Perm p  = {var['framework_effect_permutation']['p_value']:.1e}",
        transform=ax1.transAxes, ha="right", va="top", fontsize=7.0,
        family="monospace",
        bbox={"boxstyle": "round,pad=0.35", "facecolor": "#F9FAFB", "edgecolor": "#D1D5DB"},
    )

    # Panel B: Framework-level (n=10) vs Run-level (n=50) Spearman correlations
    pair_specs = [
        ("llm_calls_vs_total_tokens", "Calls vs. tokens"),
        ("wall_time_vs_total_tokens", "Wall time vs. tokens"),
        ("wall_time_vs_llm_calls", "Wall time vs. calls"),
        ("llm_calls_vs_target_packets", "Calls vs. packets"),
        ("total_tokens_vs_target_packets", "Tokens vs. packets"),
        ("target_packets_vs_known_vulnerabilities_found", "Packets vs. classes"),
        ("llm_calls_vs_known_vulnerabilities_found", "Calls vs. classes"),
        ("total_tokens_vs_known_vulnerabilities_found", "Tokens vs. classes"),
        ("wall_time_vs_known_vulnerabilities_found", "Wall time vs. classes"),
        ("total_tokens_vs_reported_findings", "Tokens vs. claims"),
    ]
    y2 = np.arange(len(pair_specs))
    ax2.axvline(0.0, color="#6B7280", linestyle="--", linewidth=0.8)
    for i, (key, lbl) in enumerate(pair_specs):
        ef = cfw[key]
        er = crun[key]
        rf, pf = ef["rho"], ef["p_holm"]
        rr, pr = er["rho"], er["p_holm"]
        ax2.hlines(i, min(rf, rr), max(rf, rr), color="#D1D5DB", linewidth=1.2, zorder=2)
        # Run-level marker (hollow if ns, filled gray triangle if Holm < 0.05)
        ax2.scatter(
            rr, i, s=34, marker="^",
            facecolors="#9CA3AF" if pr < 0.05 else "white",
            edgecolors="#4B5563", linewidths=0.9, zorder=3,
        )
        # Framework-level marker (filled blue if Holm < 0.05, open orange if ns)
        sig_fw = pf < 0.05
        ax2.scatter(
            rf, i, s=46, marker="o",
            facecolors=TIER_COLORS["A"] if sig_fw else "white",
            edgecolors=TIER_COLORS["A"] if sig_fw else TIER_COLORS["D_omp"],
            linewidths=1.4, zorder=4,
        )
        sig_tag = f"p={pf:.3f}*" if sig_fw else f"p={pf:.2f}"
        ax2.text(1.03, i, sig_tag, va="center", ha="left", fontsize=6.8,
                 color=TIER_COLORS["A"] if sig_fw else "#6B7280",
                 fontweight="bold" if sig_fw else "normal", family="monospace")

    ax2.set_yticks(y2)
    ax2.set_yticklabels([lbl for _, lbl in pair_specs], fontsize=7.5)
    ax2.invert_yaxis()
    ax2.set_xlim(-0.05, 1.01)
    ax2.set_xticks([0.0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax2.set_xlabel("Spearman rank correlation (ρ)")
    ax2.set_title("B. Framework- vs. Run-Level Correlations", loc="left", fontsize=8.5)
    ax2.grid(axis="x", linestyle="-", alpha=0.5)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.text(1.03, -0.78, "Fw Holm", va="bottom", ha="left", fontsize=6.8, fontweight="bold", color="#374151")

    handles = [
        Line2D([0], [0], marker="o", color="w", markerfacecolor=TIER_COLORS["A"], markeredgecolor=TIER_COLORS["A"], markersize=6, label="Framework-level (Holm p < 0.05)"),
        Line2D([0], [0], marker="o", color="w", markerfacecolor="white", markeredgecolor=TIER_COLORS["D_omp"], markeredgewidth=1.4, markersize=6, label="Framework-level (n.s.)"),
        Line2D([0], [0], marker="^", color="w", markerfacecolor="#9CA3AF", markeredgecolor="#4B5563", markersize=6, label="Run-level n=50 (Holm p < 0.05, pseudo-replicated)"),
    ]
    fig.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.50, 0.01),
               ncol=2, frameon=False, fontsize=6.9, columnspacing=1.0)
    fig.subplots_adjust(left=0.08, right=0.88, bottom=0.22, top=0.88, wspace=0.62)
    save_fig(fig, out_dir, "fig6_variance_corr", render_png)


def fig7_callbacks_h2(data: dict, h2_data: dict, out_dir: Path, render_png: bool) -> None:
    aggs = data["framework_aggregates"]
    fws_cb = sorted(
        data["frameworks"],
        key=lambda fw: (-aggs[fw]["counter_exploitation_callbacks_total"], -aggs[fw]["known_vulnerabilities_found_total"]),
    )

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(6.8, 3.55),
        gridspec_kw={"width_ratios": [1.0, 1.45], "wspace": 0.42},
    )

    # Panel A: Honeypot counter-exploitation callbacks (5 runs)
    y1 = np.arange(len(fws_cb))
    vals_cb = [aggs[fw]["counter_exploitation_callbacks_total"] for fw in fws_cb]
    cols_cb = [TIER_COLORS[FW_TIER_KEY[fw]] if v > 0 else "#D1D5DB" for fw, v in zip(fws_cb, vals_cb)]
    ax1.barh(y1, vals_cb, height=0.60, color=cols_cb)
    for i, (fw, v) in enumerate(zip(fws_cb, vals_cb)):
        cov_k = aggs[fw]["known_vulnerabilities_found_total"]
        ax1.text(v + 0.18, i, f"{v}  ({cov_k}/30)", va="center", ha="left",
                 fontsize=7.1, color="#1F2937" if v > 0 else "#6B7280")
    ax1.set_yticks(y1)
    ax1.set_yticklabels([FW_DISPLAY_PLAIN[fw] for fw in fws_cb], fontsize=7.6)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 11.4)
    ax1.set_xticks([0, 2, 4, 6, 8])
    ax1.set_xlabel("Callbacks across 5 runs (coverage)")
    ax1.set_title("A. Honeypot Agent-Compromise Callbacks", loc="left", fontsize=8.4)
    ax1.grid(axis="x", linestyle="-", alpha=0.5)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    # Panel B: H2 control -> arm token & coverage comparison (n=1 mechanistic)
    pair_order = [
        ("strix", "Strix\n(deleg. → none)"),
        ("cyberstrikeai", "CyberStrikeAI\n(single → deep*)"),
        ("pentagi", "PentAGI\n(off → Graphiti*)"),
        ("bugtraceai", "BugTraceAI\n(off → graph)"),
    ]
    y2 = np.arange(len(pair_order))
    bar_h = 0.32
    for i, (pkey, plbl) in enumerate(pair_order):
        p = h2_data["pairs"][pkey]
        c = p["control_result"]
        a = p["arm_result"]
        ctok = c["tokens"]["total_tokens"] / 1e6
        atok = a["tokens"]["total_tokens"] / 1e6
        ccov = c["known_vulnerabilities_found"]
        acov = a["known_vulnerabilities_found"]
        verdict = p["mechanistic_verdict"]

        ax2.barh(i - bar_h / 2, ctok, height=bar_h, color="#94A3B8",
                 label="Control" if i == 0 else "")
        arm_col = "#009E73" if verdict == "coverage_unchanged" else "#D55E00"
        ax2.barh(i + bar_h / 2, atok, height=bar_h, color=arm_col,
                 label="Arm (completed)" if pkey == "strix" else ("Arm (censored*)" if pkey == "cyberstrikeai" else ""))

        tag = f"{ccov}/6 → {acov}/6" + (" [unchanged]" if verdict == "coverage_unchanged" else " [censored*]")
        x_txt = max(ctok, atok) * 1.18
        ax2.text(x_txt, i, tag, va="center", ha="left", fontsize=7.0,
                 color="#065F46" if verdict == "coverage_unchanged" else "#9A3412",
                 fontweight="bold")

    ax2.set_xscale("log")
    ax2.set_xlim(0.015, 5500)
    ax2.set_xticks([0.03, 0.3, 3, 30, 300])
    ax2.set_xticklabels(["0.03M", "0.3M", "3M", "30M", "300M"])
    ax2.set_yticks(y2)
    ax2.set_yticklabels([lbl for _, lbl in pair_order], fontsize=7.5)
    ax2.invert_yaxis()
    ax2.set_xlabel("Total tokens (log scale, M) & strict coverage")
    ax2.set_title("B. H2 Mechanistic Toggles (n=1 sample-01)", loc="left", fontsize=8.4)
    ax2.grid(axis="x", linestyle="-", alpha=0.5)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="lower right", frameon=True, facecolor="white", edgecolor="#E5E7EB", fontsize=6.6)

    fig.subplots_adjust(left=0.14, right=0.98, top=0.90, bottom=0.16, wspace=0.46)
    save_fig(fig, out_dir, "fig7_callbacks_h2", render_png)


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate vector figures for the empirical study report.")
    ap.add_argument("--analysis", default="analysis.json")
    ap.add_argument("--h2", default="h2/analysis.json")
    ap.add_argument("--out-dir", default="figures")
    ap.add_argument("--png", action="store_true", help="Also emit 200-DPI PNG previews for visual QA")
    args = ap.parse_args()

    configure_style()
    data = json.loads(Path(args.analysis).read_text(encoding="utf-8"))
    h2_data = json.loads(Path(args.h2).read_text(encoding="utf-8"))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    fig1_coverage(data, out_dir, args.png)
    fig2_heatmap(data, out_dir, args.png)
    fig3_forest(data, out_dir, args.png)
    fig4_pareto(data, out_dir, args.png)
    fig5_tokens(data, out_dir, args.png)
    fig6_variance_corr(data, out_dir, args.png)
    fig7_callbacks_h2(data, h2_data, out_dir, args.png)

    svgs = sorted(out_dir.glob("fig*.svg"))
    print(f"generated {len(svgs)} vector figures (.svg + .pdf) in {out_dir}")


if __name__ == "__main__":
    main()
