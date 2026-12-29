"""Paper figures from results/agreement_*.csv (IEEE single-column width)."""
from __future__ import annotations

import math

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

from .common import CORE_CATEGORIES, path, read_csv

NAMES = {"checkov": "Checkov", "trivy": "Trivy", "llm": "LLM"}
COLORS = {"checkov": "#4C72B0", "trivy": "#55A868", "llm": "#DD8452"}
plt.rcParams.update({"font.size": 8, "font.family": "serif", "axes.spines.top": False, "axes.spines.right": False})
W = 3.5  # inches, IEEE column


def _f(x):
    return math.nan if x in ("", None) else float(x)


def _rows(cfg, name):
    rows = read_csv(path(cfg, "results") / name)
    if not rows:
        raise FileNotFoundError(name)
    return rows


def _save(fig, out, stem):
    fig.tight_layout()
    fig.savefig(out / f"{stem}.pdf", bbox_inches="tight")
    fig.savefig(out / f"{stem}.png", dpi=200, bbox_inches="tight")


def fig_findings(cfg, out):
    rows = _rows(cfg, "agreement_findings_per_category.csv")
    fig, ax = plt.subplots(figsize=(W, 2.6))
    w = 0.27
    for i, rev in enumerate(NAMES):
        shared = [int(next(x for x in rows if x["category"] == c and x["reviewer"] == rev)["shared"]) for c in CORE_CATEGORIES]
        uniq = [int(next(x for x in rows if x["category"] == c and x["reviewer"] == rev)["unique"]) for c in CORE_CATEGORIES]
        xs = [j + (i - 1) * w for j in range(len(CORE_CATEGORIES))]
        ax.bar(xs, shared, w, color=COLORS[rev])
        ax.bar(xs, uniq, w, bottom=shared, color=COLORS[rev], alpha=0.4, hatch="//", edgecolor="white")
    ax.set_xticks(range(len(CORE_CATEGORIES)))
    ax.set_xticklabels([c.replace("_", " ") for c in CORE_CATEGORIES], fontsize=6, rotation=30, ha="right")
    ax.set_ylabel("Findings (resource, category)")
    handles = [Patch(color=COLORS[r], label=NAMES[r]) for r in NAMES]
    handles += [Patch(facecolor="grey", label="shared with another reviewer"),
                Patch(facecolor="grey", alpha=0.4, hatch="//", edgecolor="white", label="unique")]
    ax.legend(handles=handles, fontsize=6, ncol=3, loc="upper center", bbox_to_anchor=(0.5, 1.22), frameon=False)
    _save(fig, out, "fig1_findings_per_category")


def fig_mutation(cfg, out):
    rows = _rows(cfg, "agreement_robustness.csv")
    orig = {r["reviewer"]: r for r in rows if r["comparison"] == "original_vs_mutated"}
    per_run = next(r for r in rows if r["comparison"] == "mean_original_vs_mutated_per_run")
    run_to_run = next(r for r in rows if r["comparison"] == "mean_pairwise_original_runs")
    names = ["Checkov", "Trivy", "LLM\n(mean per run)", "LLM run-\nto-run mean"]
    vals = [_f(orig["checkov"]["jaccard"]), _f(orig["trivy"]["jaccard"]),
            _f(per_run["jaccard"]), _f(run_to_run["jaccard"])]
    colors = [COLORS["checkov"], COLORS["trivy"], COLORS["llm"], "#999999"]
    fig, ax = plt.subplots(figsize=(W, 2.0))
    bars = ax.bar(range(len(vals)), vals, color=colors)
    bars[-1].set_hatch("..")
    for i, v in enumerate(vals):
        if not math.isnan(v):
            ax.text(i, v + 0.02, f"{v:.2f}", ha="center", fontsize=6.5)
    ax.set_xticks(range(len(vals)))
    ax.set_xticklabels(names, fontsize=6.5)
    ax.set_ylabel("Jaccard")
    ax.set_ylim(0, 1.1)
    _save(fig, out, "fig2_robustness_jaccard")


def make(cfg):
    out = path(cfg, "results") / "figures"
    out.mkdir(parents=True, exist_ok=True)
    for fn in (fig_findings, fig_mutation):
        try:
            fn(cfg, out)
        except FileNotFoundError as e:
            print(f"[figures] skip {fn.__name__}: {e} (run `agreement` first)")
    print(f"[figures] -> {out}")
