"""Rule-map audit: a stratified sample of rules for the author to label blind, and agreement of those labels with the map."""
from __future__ import annotations

import math
import random
from collections import defaultdict
from pathlib import Path

from .agreement import cohen_kappa
from .common import CATEGORIES, path, read_csv, write_csv
from .scanners import EXCLUDED, load_rule_map

AUDIT_FIELDS = ["tool", "rule_id", "rule_name", "author_category", "notes"]
VALID = [*CATEGORIES, EXCLUDED]


def _audit_path(cfg: dict) -> Path:
    return Path(cfg["_root"]) / cfg["mappings"]["rule_map_audit"]


def _allocate(sizes: dict[str, int], total: int) -> dict[str, int]:
    """Proportional allocation by largest remainder, so the strata sum to total."""
    n = sum(sizes.values())
    quota = {c: total * s / n for c, s in sizes.items()}
    alloc = {c: math.floor(q) for c, q in quota.items()}
    short = total - sum(alloc.values())
    for c in sorted(quota, key=lambda c: (-(quota[c] - alloc[c]), c))[:short]:
        alloc[c] += 1
    return alloc


def sample_rule_audit(cfg: dict, total: int = 80) -> None:
    dest = _audit_path(cfg)
    if dest.exists():
        print(f"[audit] {dest} exists; not overwritten (it holds your labels)")
        return
    by_cat = defaultdict(list)
    for r in read_csv(Path(cfg["_root"]) / cfg["mappings"]["rule_map"]):
        if r.get("category"):
            by_cat[r["category"]].append(r)
    alloc = _allocate({c: len(v) for c, v in by_cat.items()}, total)
    rng = random.Random(cfg["seed"])
    picked = []
    for c in sorted(by_cat):
        pool = sorted(by_cat[c], key=lambda r: (r["tool"], r["rule_id"]))
        for r in rng.sample(pool, alloc[c]):
            picked.append({"tool": r["tool"], "rule_id": r["rule_id"], "rule_name": r["rule_name"],
                           "author_category": "", "notes": ""})
    picked.sort(key=lambda r: (r["tool"], r["rule_id"]))
    write_csv(dest, picked, AUDIT_FIELDS)
    print(f"[audit] wrote {len(picked)} rules to {dest}; fill in author_category, then run `audit` again")


def rule_agreement(cfg: dict) -> None:
    dest = _audit_path(cfg)
    if not dest.exists():
        return
    mine = load_rule_map(cfg)
    filled, invalid, unknown = [], 0, 0
    for r in read_csv(dest):
        author = r["author_category"].strip()
        if not author:
            continue
        if author not in VALID:
            invalid += 1
            continue
        key = (r["tool"], r["rule_id"])
        if key not in mine:
            unknown += 1
            continue
        filled.append((author, mine[key]))
    if not filled:
        print("[audit] no author_category filled in yet")
        return
    a = [x for x, _ in filled]
    m = [y for _, y in filled]
    n = len(filled)
    rows = [{"category": "overall", "n": n, "pct_agreement": round(sum(x == y for x, y in filled) / n, 4),
             "cohen_kappa": cohen_kappa(a, m), "n_author": None, "n_map": None}]
    for c in VALID:
        ai = [x == c for x in a]
        mi = [y == c for y in m]
        if not any(ai) and not any(mi):
            continue
        rows.append({"category": c, "n": n, "pct_agreement": round(sum(p == q for p, q in zip(ai, mi)) / n, 4),
                     "cohen_kappa": cohen_kappa(ai, mi), "n_author": sum(ai), "n_map": sum(mi)})
    write_csv(path(cfg, "results") / "rule_map_agreement.csv", rows,
              ["category", "n", "pct_agreement", "cohen_kappa", "n_author", "n_map"])
    print(f"[audit] {n} rules scored (invalid categories skipped: {invalid}; not in map: {unknown})")
    print(f"  overall agreement {rows[0]['pct_agreement']}  Cohen's kappa {rows[0]['cohen_kappa']}")
    print(f"  per category (one-vs-rest) -> {path(cfg, 'results') / 'rule_map_agreement.csv'}")


def run(cfg: dict) -> None:
    sample_rule_audit(cfg)
    rule_agreement(cfg)
