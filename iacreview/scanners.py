"""Run Checkov and Trivy, and normalize their output to findings."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from collections import Counter
from pathlib import Path

from .common import (classify, corpus_dir, load_manifest, norm_addr, path,
                     read_csv, read_json, write_csv, write_json, ROOT)

FINDING_FIELDS = ["reviewer", "variant", "run", "file_id", "unit_id", "resource_address",
                  "category", "rule_id", "rule_name", "severity", "explanation", "fix"]

EXCLUDED = "excluded"  # rule_map.csv category for out-of-scope rules (see labels/codebook.md)


def _safe(s: str) -> str:
    return re.sub(r"[^\w.-]+", "__", s)


def _cmd(tool: str, cfg: dict, target: Path) -> list[str]:
    t = cfg["scanners"][tool]
    if tool == "checkov":
        return [t["cmd"], "-d", str(target), "--framework", "terraform", "-o", "json",
                "--quiet", "--skip-download", *t.get("extra_args", [])]
    if tool == "trivy":
        return [t["cmd"], "config", "--format", "json", "--quiet", *t.get("extra_args", []), str(target)]
    raise ValueError(tool)


def scan_dirs(cfg: dict, variant: str) -> list[str]:
    return sorted({str(Path(m["file_id"]).parent.as_posix()) for m in load_manifest(cfg)})


def scan(cfg: dict, tools: list[str], variants: list[str], force: bool = False) -> None:
    for tool in tools:
        exe = cfg["scanners"][tool]["cmd"]
        if not shutil.which(exe):
            raise SystemExit(f"{tool}: '{exe}' not found on PATH")
        version = subprocess.run([exe, "--version"], capture_output=True, text=True).stdout.strip()
        for variant in variants:
            out_dir = path(cfg, "raw_runs") / "scanners" / tool / variant
            out_dir.mkdir(parents=True, exist_ok=True)
            write_json(out_dir / "_version.json", {"tool": tool, "version": version})
            dirs = scan_dirs(cfg, variant)
            for i, d in enumerate(dirs, 1):
                dest = out_dir / f"{_safe(d)}.json"
                if dest.exists() and not force:
                    continue
                target = corpus_dir(cfg, variant) / d
                t0 = time.time()
                p = subprocess.run(_cmd(tool, cfg, target), capture_output=True, text=True)
                secs = time.time() - t0
                try:
                    out = json.loads(p.stdout) if p.stdout.strip() else None
                except json.JSONDecodeError:
                    out = None
                write_json(dest, {"dir": d, "target": str(target), "seconds": round(secs, 3),
                                  "returncode": p.returncode, "output": out,
                                  "stdout_raw": None if out is not None else p.stdout[-5000:],
                                  "stderr_tail": p.stderr[-2000:]})
                print(f"[scan] {tool}/{variant} {i}/{len(dirs)} {d} ({secs:.1f}s)")


# ------------------------------------------------------------ parsing

def _checkov_failed(output) -> list[dict]:
    blocks = output if isinstance(output, list) else [output]
    res = []
    for b in blocks:
        if isinstance(b, dict) and b.get("check_type", "terraform") == "terraform":
            res.extend((b.get("results") or {}).get("failed_checks") or [])
    return res


def parse_checkov(rec: dict, base: Path):
    for fc in _checkov_failed(rec.get("output") or {}):
        fp = fc.get("file_abs_path") or str(Path(rec["target"]) / str(fc.get("file_path", "")).lstrip("/"))
        yield {"abs": fp, "resource": fc.get("resource", ""), "rule_id": fc.get("check_id", ""),
               "rule_name": fc.get("check_name", ""), "severity": fc.get("severity") or ""}


def parse_trivy(rec: dict, base: Path):
    out = rec.get("output") or {}
    for r in out.get("Results") or []:
        tgt = r.get("Target", "")
        for m in r.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            cm = m.get("CauseMetadata") or {}
            res = cm.get("Resource", "")
            yield {"abs": str(Path(rec["target"]) / tgt), "resource": res,
                   "rule_id": m.get("ID") or m.get("AVDID", ""), "rule_name": m.get("Title", ""),
                   "severity": m.get("Severity", "")}


PARSERS = {"checkov": parse_checkov, "trivy": parse_trivy}


def load_rule_map(cfg: dict) -> dict:
    p = Path(cfg["_root"]) / cfg["mappings"]["rule_map"]
    return {(r["tool"], r["rule_id"]): r["category"] for r in read_csv(p) if r.get("category")}


def resource_index(cfg: dict, variant: str) -> dict:
    """file_id -> set of resource addresses present in that variant."""
    from . import hcl
    idx = {}
    for m in load_manifest(cfg):
        t = (corpus_dir(cfg, variant) / m["file_id"]).read_text(encoding="utf-8", errors="replace")
        try:
            idx[m["file_id"]] = {b.address for b in hcl.resource_blocks(t)}
        except hcl.HCLError:
            idx[m["file_id"]] = set()
    return idx


def matches_exclusion(rule_name: str, terms: list[str]) -> bool:
    low = rule_name.lower()
    return any(t.lower() in low for t in terms)


def write_excluded_summary(cfg: dict, removed: Counter, observed: dict) -> None:
    names = dict(observed)
    for r in read_csv(Path(cfg["_root"]) / cfg["mappings"]["rule_map"]):
        if r.get("category") == EXCLUDED:
            names[(r["tool"], r["rule_id"])] = r["rule_name"]
    rows = []
    for (tool, rule_id), rule_name in names.items():
        orig, mut = removed[(tool, rule_id, "original")], removed[(tool, rule_id, "mutated")]
        rows.append({"tool": tool, "rule_id": rule_id, "rule_name": rule_name,
                     "findings_removed_original": orig, "findings_removed_mutated": mut,
                     "findings_removed_total": orig + mut})
    rows.sort(key=lambda x: (-x["findings_removed_total"], x["tool"], x["rule_id"]))
    write_csv(path(cfg, "results") / "excluded_rules_summary.csv", rows,
              ["tool", "rule_id", "rule_name", "findings_removed_original", "findings_removed_mutated",
               "findings_removed_total"])


def normalize(cfg: dict, tools: list[str], variants: list[str]) -> list[dict]:
    manifest = {m["file_id"]: m for m in load_manifest(cfg)}
    rule_map = load_rule_map(cfg)
    seen_rules, rows, dropped = {}, [], 0
    excluded, removed, observed = Counter(), Counter(), {}
    terms = [t.lower() for t in cfg["scope_exclusion_terms"]] if cfg["use_exclusion_terms"] else []
    if cfg["use_exclusion_terms"]:
        (path(cfg, "results") / "exclusion_terms.txt").write_text(
            "\n".join(cfg["scope_exclusion_terms"]) + "\n", encoding="utf-8")
    for variant in variants:
        base = corpus_dir(cfg, variant).resolve()
        res_idx = resource_index(cfg, variant)
        for tool in tools:
            d = path(cfg, "raw_runs") / "scanners" / tool / variant
            dedupe = set()
            for f in sorted(d.glob("*.json")):
                if f.name.startswith("_"):
                    continue
                rec = read_json(f)
                for hit in PARSERS[tool](rec, base):
                    try:
                        fid = Path(hit["abs"]).resolve().relative_to(base).as_posix()
                    except ValueError:
                        continue
                    if fid not in manifest:
                        continue
                    addr = norm_addr(hit["resource"])
                    if addr not in res_idx.get(fid, set()):
                        dropped += 1  # not a resource we can score (provider, variable, ...)
                        continue
                    key = (fid, addr, hit["rule_id"])
                    if key in dedupe:
                        continue
                    dedupe.add(key)
                    cat = rule_map.get((tool, hit["rule_id"]))
                    source = "manual" if cat else "keyword"
                    if not cat and terms and matches_exclusion(hit["rule_name"], terms):
                        cat, source = EXCLUDED, "keyword-exclusion"
                    cat = cat or classify(hit["rule_name"])
                    seen_rules[(tool, hit["rule_id"])] = {"tool": tool, "rule_id": hit["rule_id"],
                                                          "rule_name": hit["rule_name"], "category": cat,
                                                          "source": source}
                    if cat == EXCLUDED:
                        excluded[(tool, variant)] += 1
                        removed[(tool, hit["rule_id"], variant)] += 1
                        observed[(tool, hit["rule_id"])] = hit["rule_name"]
                        continue
                    rows.append({"reviewer": tool, "variant": variant, "run": "1", "file_id": fid,
                                 "unit_id": manifest[fid]["unit_id"], "resource_address": addr,
                                 "category": cat, "rule_id": hit["rule_id"], "rule_name": hit["rule_name"],
                                 "severity": hit["severity"], "explanation": "", "fix": ""})
    write_csv(path(cfg, "runs") / "findings_scanners.csv", rows, FINDING_FIELDS)
    sugg = sorted(seen_rules.values(), key=lambda r: (r["tool"], r["rule_id"]))
    write_csv(Path(cfg["_root"]) / cfg["mappings"]["rule_map_suggested"], sugg,
              ["tool", "rule_id", "rule_name", "category", "source"])
    print(f"[normalize] {len(rows)} scanner findings; {dropped} non-resource findings dropped; "
          f"{sum(excluded.values())} out-of-scope findings dropped (category '{EXCLUDED}' in rule map)")
    for (tool, variant), n in sorted(excluded.items()):
        print(f"  excluded {tool}/{variant}: {n}")
    print(f"  Review {cfg['mappings']['rule_map_suggested']} and copy corrected rows into {cfg['mappings']['rule_map']}")
    write_excluded_summary(cfg, removed, observed)
    return rows
