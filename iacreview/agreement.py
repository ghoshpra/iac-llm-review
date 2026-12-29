"""Agreement study on the core categories: Checkov, Trivy and the LLM (majority of its runs).

RQ1 pairwise and multi-rater agreement, RQ2 findings unique to one reviewer, RQ3 robustness to
renaming and run-to-run variation, RQ4 detection and paired discrimination on KICS files.
Also cost. KICS results are the table CSV (Table IV).
"""
from __future__ import annotations

import math
import shutil
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path

from .common import (CORE_CATEGORIES, classify, load_manifest, norm_category, path, read_csv,
                     read_json, write_csv, write_json)
from .scanners import resource_index

REVIEWERS = ["checkov", "trivy", "llm"]
SCANNERS = ["checkov", "trivy"]
PAIRS = list(combinations(REVIEWERS, 2))
ALL3 = "checkov vs trivy vs llm"
JUDGMENT, COVERAGE = "judgment_difference", "coverage_gap"


# ------------------------------------------------------------ statistics

def cohen_kappa(a: list, b: list) -> float | None:
    n = len(a)
    if n == 0:
        return None
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    if pe == 1:
        return None  # no variation in the ratings, kappa is undefined
    return round((po - pe) / (1 - pe), 4)


def fleiss_kappa(table: list[list[int]]) -> float | None:
    """table[i][j]: number of raters who put subject i in category j (same rater count for every subject)."""
    N = len(table)
    n = sum(table[0]) if N else 0
    if n < 2:
        return None
    p = [sum(row[j] for row in table) / (N * n) for j in range(len(table[0]))]
    p_bar = sum((sum(x * x for x in row) - n) / (n * (n - 1)) for row in table) / N
    p_e = sum(x * x for x in p)
    if p_e == 1:
        return None
    return round((p_bar - p_e) / (1 - p_e), 4)


def binary_fleiss(flags: list[list[bool]]) -> float | None:
    """flags[rater][subject] -> Fleiss' kappa for yes/no ratings."""
    if not flags or not flags[0]:
        return None
    table = [[sum(not f[i] for f in flags), sum(bool(f[i]) for f in flags)] for i in range(len(flags[0]))]
    return fleiss_kappa(table)


def jaccard(a: set, b: set) -> float | None:
    u = a | b
    return round(len(a & b) / len(u), 4) if u else None


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (round((c - h) / d, 4), round((c + h) / d, 4))


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


# ------------------------------------------------------------ data

def core(keys: set) -> set:
    return {k for k in keys if k[2] in CORE_CATEGORIES}


def get(sets: dict, rev: str, variant: str) -> set:
    return sets.get((rev, variant), set())


def reviewer_sets(cfg: dict):
    """(reviewer, variant) -> set of (file_id, address, category); LLM = majority over its runs.
    HALLUCINATED LLM findings (resource not in the corpus) are counted, not scored."""
    sets: dict = {}
    llm_runs = defaultdict(lambda: defaultdict(set))
    hallucinated = Counter()
    for r in read_csv(path(cfg, "runs") / "findings_scanners.csv"):
        sets.setdefault((r["reviewer"], r["variant"]), set()).add((r["file_id"], r["resource_address"], r["category"]))
    for r in read_csv(path(cfg, "runs") / "findings_llm.csv"):
        key = (r["file_id"], r["resource_address"], r["category"])
        if r["rule_id"] == "HALLUCINATED":
            hallucinated[r["variant"]] += 1
        else:
            llm_runs[r["variant"]][r["run"]].add(key)
    for variant, runs in llm_runs.items():
        counts = Counter(k for s in runs.values() for k in s)
        need = len(runs) // 2 + 1
        sets[("llm", variant)] = {k for k, c in counts.items() if c >= need}
    runs_out = {v: dict(runs) for v, runs in llm_runs.items()}
    return sets, runs_out, dict(hallucinated)


def resources(cfg: dict) -> list[tuple[str, str]]:
    idx = resource_index(cfg, "original")
    return sorted((fid, addr) for fid, addrs in idx.items() for addr in addrs)


def _kics_map_path(cfg: dict) -> Path:
    return Path(cfg["_root"]) / cfg["mappings"]["kics_query_map"]


def kics_query_map(cfg: dict) -> dict[str, str]:
    dest = _kics_map_path(cfg)
    if not dest.exists():
        queries: dict = {}
        for m in load_manifest(cfg):
            if m["source"] == "kics":
                q = queries.setdefault(m["kics_query"], {"kics_query": m["kics_query"],
                                                         "kics_category": m["kics_category"], "n_files": 0})
                q["n_files"] += 1
        rows = []
        for q in sorted(queries.values(), key=lambda r: r["kics_query"]):
            sugg = classify(f'{q["kics_query"]} {q["kics_category"]}')
            rows.append({"kics_query": q["kics_query"], "category": sugg, "suggested_category": sugg,
                         "kics_category": q["kics_category"], "n_files": q["n_files"]})
        write_csv(dest, rows, ["kics_query", "category", "suggested_category", "kics_category", "n_files"])
        print(f"[agreement] wrote {dest} from keyword suggestions; verify the category column before trusting RQ4")
    return {r["kics_query"]: norm_category(r["category"]) for r in read_csv(dest)}


# ------------------------------------------------------------ RQ1

def rq1(sets: dict, universe: list):
    n = len(universe)
    orig = {r: get(sets, r, "original") for r in REVIEWERS}
    flagged = {r: {(f, a) for f, a, _ in orig[r]} for r in REVIEWERS}
    flags = {r: [k in flagged[r] for k in universe] for r in REVIEWERS}
    res = []
    for x, y in PAIRS:
        fx, fy = flags[x], flags[y]
        res.append({"comparison": f"{x} vs {y}", "n_resources": n,
                    "pct_agreement": round(sum(p == q for p, q in zip(fx, fy)) / n, 4),
                    "cohen_kappa": cohen_kappa(fx, fy), "fleiss_kappa": None})
    all3 = [flags[r] for r in REVIEWERS]
    res.append({"comparison": ALL3, "n_resources": n,
                "pct_agreement": round(sum(len(set(t)) == 1 for t in zip(*all3)) / n, 4),
                "cohen_kappa": None, "fleiss_kappa": binary_fleiss(all3)})
    cats = []
    for c in CORE_CATEGORIES:
        fc = {r: [(f, a, c) in orig[r] for f, a in universe] for r in REVIEWERS}
        row = {"category": c, **{f"n_flagged_{r}": sum(fc[r]) for r in REVIEWERS},
               "fleiss_kappa": binary_fleiss([fc[r] for r in REVIEWERS])}
        for x, y in PAIRS:
            row[f"cohen_{x}_{y}"] = cohen_kappa(fc[x], fc[y])
        cats.append(row)
    jac = [{"comparison": f"{x} vs {y}", "n_a": len(orig[x]), "n_b": len(orig[y]),
            "n_both": len(orig[x] & orig[y]), "jaccard": jaccard(orig[x], orig[y])} for x, y in PAIRS]
    inter, union = set.intersection(*orig.values()), set().union(*orig.values())
    jac.append({"comparison": ALL3, "n_a": None, "n_b": None, "n_both": len(inter), "jaccard": jaccard(inter, union)})
    return res, cats, jac


# ------------------------------------------------------------ RQ2

def rq2(sets: dict, scanner_rows: list[dict]):
    """Findings unique to one reviewer. judgment_difference: another scanner has a rule for the same
    category that fired on the same resource type anywhere in the corpus. Otherwise coverage_gap
    (an approximation: the category match ignores whether the other rule would have applied here)."""
    fired = {(r["reviewer"], r["category"], r["resource_address"].split(".")[0]) for r in scanner_rows}
    counts: Counter = Counter()
    detail = []
    for rev in REVIEWERS:
        others = set().union(*(get(sets, o, "original") for o in REVIEWERS if o != rev))
        tools = [t for t in SCANNERS if t != rev]
        for fid, addr, cat in sorted(get(sets, rev, "original") - others):
            rtype = addr.split(".")[0]
            label = JUDGMENT if any((t, cat, rtype) in fired for t in tools) else COVERAGE
            counts[(rev, rtype, label)] += 1
            detail.append({"reviewer": rev, "file_id": fid, "resource_address": addr, "category": cat, "label": label})
    rows = [{"reviewer": rev, "resource_type": rtype, JUDGMENT: counts[(rev, rtype, JUDGMENT)],
             COVERAGE: counts[(rev, rtype, COVERAGE)]}
            for rev, rtype in sorted({(rv, rt) for rv, rt, _ in counts})]
    return rows, detail


def findings_per_category(sets: dict) -> list[dict]:
    """Per category and reviewer: findings also made by another reviewer (shared) vs. only by this one (unique)."""
    rows = []
    for c in CORE_CATEGORIES:
        for rev in REVIEWERS:
            mine = {k for k in get(sets, rev, "original") if k[2] == c}
            others = set().union(*(get(sets, o, "original") for o in REVIEWERS if o != rev))
            shared = len(mine & others)
            rows.append({"category": c, "reviewer": rev, "shared": shared,
                         "unique": len(mine) - shared, "total": len(mine)})
    return rows


# ------------------------------------------------------------ RQ3

def _pair_row(rev: str, comparison: str, a: set, b: set) -> dict:
    return {"reviewer": rev, "comparison": comparison, "n_a": len(a), "n_b": len(b),
            "n_both": len(a & b), "jaccard": jaccard(a, b)}


def _mean(xs: list) -> float | None:
    vals = [x for x in xs if x is not None]
    return round(sum(vals) / len(vals), 4) if vals else None


def rq3(sets: dict, llm_runs: dict, renames: dict, unit_of: dict) -> list[dict]:
    """Renaming robustness. The LLM is compared run against run (original run k vs. mutated run k), and
    its majority vote is kept as a secondary row. Mutated names are mapped back to the original ones."""
    inv = {u: {new: old for old, new in m.items()} for u, m in renames.items()}

    def to_original(keys: set) -> set:
        return {(f, inv.get(unit_of.get(f), {}).get(a, a), c) for f, a, c in keys}

    rows = []
    for rev in SCANNERS:
        rows.append(_pair_row(rev, "original_vs_mutated", get(sets, rev, "original"),
                              to_original(get(sets, rev, "mutated"))))
    rows.append(_pair_row("llm", "majority_original_vs_mutated", get(sets, "llm", "original"),
                          to_original(get(sets, "llm", "mutated"))))
    orig_runs, mut_runs = llm_runs.get("original", {}), llm_runs.get("mutated", {})
    per_run = []
    for k in sorted(set(orig_runs) & set(mut_runs)):
        rows.append(_pair_row("llm", f"run{k}_original_vs_mutated", orig_runs[k], to_original(mut_runs[k])))
        per_run.append(rows[-1]["jaccard"])
    run_pairs = []
    for x, y in combinations(sorted(orig_runs), 2):
        rows.append(_pair_row("llm", f"run{x}_vs_run{y}", orig_runs[x], orig_runs[y]))
        run_pairs.append(rows[-1]["jaccard"])
    for name, vals in (("mean_original_vs_mutated_per_run", per_run), ("mean_pairwise_original_runs", run_pairs)):
        rows.append({"reviewer": "llm", "comparison": name, "n_a": None, "n_b": None, "n_both": None,
                     "jaccard": _mean(vals)})
    return rows


# ------------------------------------------------------------ RQ4

def rq4(cfg: dict, sets: dict, qmap: dict):
    """Per KICS query, the target category is checked on the positive and the negative file.
    detection: flagged on the positive; same-category findings on negatives: flagged on the negative;
    discrimination: more target-category findings on the positive than on its paired negative (ties count as no);
    strict discrimination: flagged on the positive and not on its paired negative."""
    found = {rev: get(sets, rev, "original") for rev in REVIEWERS}
    files, skipped = [], 0
    for m in load_manifest(cfg):
        if m["source"] != "kics":
            continue
        target = qmap.get(m["kics_query"], "")
        if target not in CORE_CATEGORIES:
            skipped += 1
            continue
        counts = {rev: sum(1 for f, _, c in found[rev] if f == m["file_id"] and c == target) for rev in REVIEWERS}
        hit = {rev: counts[rev] > 0 for rev in REVIEWERS}
        hit["any_reviewer"] = any(hit.values())
        files.append({"file_id": m["file_id"], "kics_query": m["kics_query"], "kics_label": m["kics_label"],
                      "target_category": target, **hit, **{f"count_{rev}": counts[rev] for rev in REVIEWERS}})
    pos = [x for x in files if x["kics_label"] == "positive"]
    neg = [x for x in files if x["kics_label"] == "negative"]
    by_query = defaultdict(dict)
    for x in files:
        by_query[x["kics_query"]][x["kics_label"]] = x
    pairs = [(d["positive"], d["negative"]) for d in by_query.values() if "positive" in d and "negative" in d]
    rows = []
    for rev in [*REVIEWERS, "any_reviewer"]:
        k1, k0 = sum(x[rev] for x in pos), sum(x[rev] for x in neg)
        (dl, dh), (fl, fh) = wilson(k1, len(pos)), wilson(k0, len(neg))
        row = {"reviewer": rev, "n_positive": len(pos), "detected": k1,
               "detection_rate": round(k1 / len(pos), 4) if pos else None,
               "detection_ci_low": dl, "detection_ci_high": dh,
               "n_negative": len(neg), "negatives_with_same_category": k0,
               "negatives_with_same_category_rate": round(k0 / len(neg), 4) if neg else None,
               "negatives_with_same_category_ci_low": fl, "negatives_with_same_category_ci_high": fh,
               "n_pairs": len(pairs)}
        if rev == "any_reviewer":  # a union of reviewers has no paired discrimination
            rows.append(row)
            continue
        more = sum(p[f"count_{rev}"] > n[f"count_{rev}"] for p, n in pairs)
        strict = sum(p[rev] and not n[rev] for p, n in pairs)
        (ml, mh), (sl, sh) = wilson(more, len(pairs)), wilson(strict, len(pairs))
        row.update({"discriminated": more,
                    "discrimination_rate": round(more / len(pairs), 4) if pairs else None,
                    "discrimination_ci_low": ml, "discrimination_ci_high": mh,
                    "strict_discriminated": strict,
                    "strict_discrimination_rate": round(strict / len(pairs), 4) if pairs else None,
                    "strict_discrimination_ci_low": sl, "strict_discrimination_ci_high": sh})
        rows.append(row)
    mc = _mcnemar_table([(x, y, [f[x] for f in pos], [f[y] for f in pos]) for x, y in PAIRS])
    mc_disc = _mcnemar_table([(x, y, [p[f"count_{x}"] > n[f"count_{x}"] for p, n in pairs],
                               [p[f"count_{y}"] > n[f"count_{y}"] for p, n in pairs]) for x, y in PAIRS])
    return rows, mc, mc_disc, files, skipped


def holm_adjust(pvals: list[float]) -> list[float]:
    """Holm-Bonferroni step-down adjustment, returned in the input order."""
    m = len(pvals)
    running, adj = 0.0, [0.0] * m
    for rank, i in enumerate(sorted(range(m), key=lambda i: pvals[i])):
        running = max(running, min(1.0, (m - rank) * pvals[i]))
        adj[i] = running
    return adj


def _mcnemar_table(tests: list[tuple[str, str, list[bool], list[bool]]]) -> list[dict]:
    rows = []
    for x, y, a, b in tests:
        a_only = sum(i and not j for i, j in zip(a, b))
        b_only = sum(j and not i for i, j in zip(a, b))
        rows.append({"a": x, "b": y, "a_only": a_only, "b_only": b_only,
                     "both": sum(i and j for i, j in zip(a, b)), "p": mcnemar_exact(a_only, b_only)})
    for r, p_holm in zip(rows, holm_adjust([r["p"] for r in rows])):
        r["p_value"] = round(r.pop("p"), 5)
        r["p_value_holm"] = round(p_holm, 5)
    return rows


def kics_both_flagged(files: list[dict], scanner_rows: list[dict]) -> list[dict]:
    """Queries where Checkov flags the target category on both files, with the Checkov findings behind each flag.
    same_rule_on_both: the same rule ID fires on both files."""
    checkov = [r for r in scanner_rows if r["reviewer"] == "checkov"]
    by_query = defaultdict(dict)
    for f in files:
        by_query[f["kics_query"]][f["kics_label"]] = f
    rows = []
    for q, d in sorted(by_query.items()):
        if "positive" not in d or "negative" not in d or not (d["positive"]["checkov"] and d["negative"]["checkov"]):
            continue
        target = d["positive"]["target_category"]
        found = {role: sorted({(r["rule_id"], r["resource_address"]) for r in checkov
                               if r["file_id"] == d[role]["file_id"] and r["category"] == target})
                 for role in ("positive", "negative")}
        rules = {role: {rid for rid, _ in hits} for role, hits in found.items()}
        rows.append({"kics_query": q, "target_category": target,
                     "positive_file": d["positive"]["file_id"],
                     "positive_findings": "; ".join(f"{rid} {addr}" for rid, addr in found["positive"]),
                     "negative_file": d["negative"]["file_id"],
                     "negative_findings": "; ".join(f"{rid} {addr}" for rid, addr in found["negative"]),
                     "same_rule_on_both": bool(rules["positive"] & rules["negative"])})
    return rows


# ------------------------------------------------------------ cost

def cost_rows(cfg: dict) -> list[dict]:
    rows = []
    manifest = load_manifest(cfg)
    files_in_dir = Counter(Path(m["file_id"]).parent.as_posix() for m in manifest)
    for tool in ("checkov", "trivy"):
        d = path(cfg, "raw_runs") / "scanners" / tool / "original"
        secs = []
        for f in d.glob("*.json"):
            if f.name.startswith("_"):
                continue
            rec = read_json(f)
            n = files_in_dir.get(rec["dir"], 1)
            secs += [rec["seconds"] / n] * n
        if secs:
            secs.sort()
            rows.append({"reviewer": tool, "median_seconds_per_file": round(secs[len(secs) // 2], 3),
                         "total_seconds": round(sum(secs), 1), "cost_usd_per_file": 0.0})
    usage = [u for u in read_csv(path(cfg, "runs") / "llm_usage.csv") if u["variant"] == "original"]
    if usage:
        per_file = sorted(float(u["seconds"]) / int(u["n_files"]) for u in usage if u["seconds"])
        costs = [float(u["cost_usd"]) / int(u["n_files"]) for u in usage if u["cost_usd"] not in ("", "None")]
        rows.append({"reviewer": "llm (per run)",
                     "median_seconds_per_file": round(per_file[len(per_file) // 2], 3) if per_file else None,
                     "total_seconds": round(sum(float(u["seconds"]) for u in usage if u["seconds"]), 1),
                     "cost_usd_per_file": round(sum(costs) / len(costs), 5) if costs else None})
    return rows


# ------------------------------------------------------------ main

def run_all(cfg: dict) -> None:
    out = path(cfg, "results")
    if not read_csv(path(cfg, "runs") / "findings_llm.csv"):
        raise SystemExit("runs/findings_llm.csv is empty: run `llm` and `normalize` first")
    mutation_map = path(cfg, "corpus") / "mutation_map.json"
    if not mutation_map.exists():
        raise SystemExit("corpus/mutation_map.json is missing: run `mutate` first")
    universe = resources(cfg)
    raw_sets, raw_runs, hallucinated = reviewer_sets(cfg)
    sets = {k: core(v) for k, v in raw_sets.items()}
    llm_runs = {v: {r: core(s) for r, s in runs.items()} for v, runs in raw_runs.items()}
    scanner_rows = [r for r in read_csv(path(cfg, "runs") / "findings_scanners.csv")
                    if r["variant"] == "original" and r["category"] in CORE_CATEGORIES]
    unit_of = {m["file_id"]: m["unit_id"] for m in load_manifest(cfg)}

    r1_res, r1_cat, r1_jac = rq1(sets, universe)
    r2_rows, r2_detail = rq2(sets, scanner_rows)
    r3_rows = rq3(sets, llm_runs, read_json(mutation_map), unit_of)
    r4_rows, r4_mc, r4_disc_mc, r4_files, skipped = rq4(cfg, sets, kics_query_map(cfg))
    cost = cost_rows(cfg)

    write_csv(out / "agreement_resource.csv", r1_res,
              ["comparison", "n_resources", "pct_agreement", "cohen_kappa", "fleiss_kappa"])
    write_csv(out / "agreement_category.csv", r1_cat,
              ["category", "n_flagged_checkov", "n_flagged_trivy", "n_flagged_llm", "fleiss_kappa",
               "cohen_checkov_trivy", "cohen_checkov_llm", "cohen_trivy_llm"])
    write_csv(out / "agreement_jaccard.csv", r1_jac, ["comparison", "n_a", "n_b", "n_both", "jaccard"])
    write_csv(out / "agreement_findings_per_category.csv", findings_per_category(sets),
              ["category", "reviewer", "shared", "unique", "total"])
    write_csv(out / "agreement_disagreement.csv", r2_rows, ["reviewer", "resource_type", JUDGMENT, COVERAGE])
    write_csv(out / "agreement_disagreement_detail.csv", r2_detail,
              ["reviewer", "file_id", "resource_address", "category", "label"])
    write_csv(out / "agreement_robustness.csv", r3_rows,
              ["reviewer", "comparison", "n_a", "n_b", "n_both", "jaccard"])
    write_csv(out / "agreement_kics.csv", r4_rows,
              ["reviewer", "n_positive", "detected", "detection_rate", "detection_ci_low", "detection_ci_high",
               "n_negative", "negatives_with_same_category", "negatives_with_same_category_rate",
               "negatives_with_same_category_ci_low", "negatives_with_same_category_ci_high",
               "n_pairs", "discriminated", "discrimination_rate", "discrimination_ci_low", "discrimination_ci_high",
               "strict_discriminated", "strict_discrimination_rate", "strict_discrimination_ci_low",
               "strict_discrimination_ci_high"])
    mc_fields = ["a", "b", "a_only", "b_only", "both", "p_value", "p_value_holm"]
    write_csv(out / "agreement_kics_mcnemar.csv", r4_mc, mc_fields)
    write_csv(out / "agreement_kics_discrimination_mcnemar.csv", r4_disc_mc, mc_fields)
    write_csv(out / "agreement_kics_files.csv", r4_files,
              ["file_id", "kics_query", "kics_label", "target_category", *REVIEWERS, "any_reviewer",
               *[f"count_{r}" for r in REVIEWERS]])
    both = kics_both_flagged(r4_files, scanner_rows)
    write_csv(out / "kics_both_flagged.csv", both,
              ["kics_query", "target_category", "positive_file", "positive_findings",
               "negative_file", "negative_findings", "same_rule_on_both"])
    write_csv(out / "cost_latency.csv", cost)
    shutil.copyfile(_kics_map_path(cfg), out / "kics_query_map_used.csv")

    write_json(out / "agreement.json", {
        "n_resources": len(universe), "scope": "core (6 named categories; 'other' excluded)",
        "llm_hallucinated_findings_excluded": hallucinated,
        "rq1": {"resource": r1_res, "category": r1_cat, "jaccard": r1_jac},
        "rq2": r2_rows, "rq3": r3_rows,
        "rq4": {"files_evaluated": len(r4_files), "files_skipped_target_not_core": skipped,
                "by_reviewer": r4_rows, "mcnemar_positives": r4_mc, "mcnemar_discrimination": r4_disc_mc},
        "cost": cost})

    print(f"[agreement] {len(universe)} resources, scope=core, LLM hallucinated findings excluded: {hallucinated}")
    for r in r1_res:
        print(f"  RQ1 {r['comparison']:24} agreement {r['pct_agreement']}  kappa(cohen) {r['cohen_kappa']}  "
              f"kappa(fleiss) {r['fleiss_kappa']}")
    for r in r4_rows:
        disc = "" if "discriminated" not in r else (
            f"  discrimination {r['discriminated']}/{r['n_pairs']} (strict {r['strict_discriminated']})")
        print(f"  RQ4 {r['reviewer']:13} detection {r['detected']}/{r['n_positive']}  "
              f"same-category on negatives {r['negatives_with_same_category']}/{r['n_negative']}{disc}")
    for r in cost:
        print(f"  cost {r['reviewer']:16} median s/file {r['median_seconds_per_file']}  "
              f"usd/file {r['cost_usd_per_file']}")
    print(f"  Checkov flags the target on both files for {len(both)} queries; "
          f"same rule on both: {sum(r['same_rule_on_both'] for r in both)}")
    print(f"  -> {out}")
