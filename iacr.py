#!/usr/bin/env python3
"""iacr: experiment harness for "Comparing LLM Reviewers with Rule-Based Scanners for Terraform Security".

Run `python iacr.py <command> -h` for options. Typical order:
  fetch -> mutate -> scan -> llm -> normalize -> agreement -> figures
"""
import argparse

from iacreview import agreement, audit, corpus, figures, llm, scanners
from iacreview.common import apply_variant, load_config

VARIANTS = ["original", "mutated"]
TOOLS = ["checkov", "trivy"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None, help="path to config.yaml")
    ap.add_argument("--variant", default=None, help="run a variant from config.yaml (keyword_only, keyword_scoped)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("fetch", help="clone pinned TerraGoat + KICS and build corpus/original + manifest")
    sub.add_parser("mutate", help="create corpus/mutated (renamed, comment-free, reordered)")

    p = sub.add_parser("scan", help="run Checkov / Trivy")
    p.add_argument("--tools", nargs="+", default=TOOLS, choices=TOOLS)
    p.add_argument("--variants", nargs="+", default=VARIANTS, choices=VARIANTS)
    p.add_argument("--force", action="store_true", help="re-run even if output exists")

    p = sub.add_parser("llm", help="run the LLM reviewer (resumable)")
    p.add_argument("--variants", nargs="+", default=VARIANTS, choices=VARIANTS)
    p.add_argument("--runs", nargs="+", type=int, help="run numbers, default 1..llm.runs")
    p.add_argument("--limit", type=int, help="only the first N units (dry run)")

    p = sub.add_parser("normalize", help="turn raw scanner + LLM output into findings CSVs")
    p.add_argument("--variants", nargs="+", default=VARIANTS, choices=VARIANTS)

    sub.add_parser("agreement", help="agreement study (RQ1-RQ4), cost; writes results/agreement_*.csv")
    sub.add_parser("audit", help="rule-map audit: write the blind sample once; score your labels against the map")
    sub.add_parser("figures", help="make Figs. 1-2")

    a = ap.parse_args()
    cfg = load_config(a.config)
    if a.variant:
        apply_variant(cfg, a.variant)
    if a.cmd == "fetch":
        corpus.fetch(cfg)
    elif a.cmd == "mutate":
        corpus.mutate(cfg)
    elif a.cmd == "scan":
        scanners.scan(cfg, a.tools, a.variants, a.force)
    elif a.cmd == "llm":
        llm.run(cfg, a.variants, a.runs, a.limit)
    elif a.cmd == "normalize":
        scanners.normalize(cfg, TOOLS, a.variants)
        llm.normalize(cfg, a.variants)
    elif a.cmd == "agreement":
        agreement.run_all(cfg)
    elif a.cmd == "audit":
        audit.run(cfg)
    elif a.cmd == "figures":
        figures.make(cfg)


if __name__ == "__main__":
    main()
