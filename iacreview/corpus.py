"""Corpus: fetch pinned sources, generate mutated variants."""
from __future__ import annotations

import hashlib
import json
import random
import re
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path

from . import hcl
from .common import corpus_dir, load_manifest, path, write_csv, write_json

MANIFEST_FIELDS = ["file_id", "source", "unit_id", "provider", "kics_label", "kics_query", "kics_category"]


def _git(args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def _clone(name: str, src: dict, cache: Path) -> tuple[Path, str]:
    dest = cache / name
    if not dest.exists():
        print(f"[fetch] cloning {src['url']}")
        _git(["clone", "--quiet", src["url"], str(dest)])
    if src.get("commit"):
        _git(["checkout", "--quiet", src["commit"]], cwd=dest)
    return dest, _git(["rev-parse", "HEAD"], cwd=dest)


def _unit_id(source: str, rel: Path, scope: str) -> str:
    if scope == "dir" or rel.parent.name != "test":
        return f"{source}/{rel.parent.as_posix()}"
    return f"{source}/{rel.as_posix()}"


def fetch(cfg: dict) -> None:
    cache = path(cfg, "cache")
    out = corpus_dir(cfg, "original")
    if out.exists():
        shutil.rmtree(out)
    rng = random.Random(cfg["seed"])
    rows, pins = [], {}
    for name, src in cfg["sources"].items():
        if not src.get("enabled", True):
            continue
        repo, sha = _clone(name, src, cache)
        pins[name] = {"url": src["url"], "commit": sha}
        files = sorted(p for p in repo.glob(src["glob"]) if p.is_file())
        if name == "kics":
            files = _select_kics(files, repo, src, rng)
        for f in files:
            rel = f.relative_to(repo)
            dest = out / name / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, dest)
            row = {"file_id": f"{name}/{rel.as_posix()}", "source": name,
                   "unit_id": _unit_id(name, rel, src.get("scope", "dir")),
                   "provider": _provider(rel), "kics_label": "", "kics_query": "", "kics_category": ""}
            if name == "kics":
                row.update(_kics_meta(f))
            rows.append(row)
    write_csv(path(cfg, "corpus") / "manifest.csv", rows, MANIFEST_FIELDS)
    write_json(path(cfg, "corpus") / "pins.json", pins)
    n_units = len({r["unit_id"] for r in rows})
    print(f"[fetch] {len(rows)} files, {n_units} review units; pins in corpus/pins.json")


def _provider(rel: Path) -> str:
    for part in rel.parts:
        if part in ("aws", "azure", "gcp", "alicloud", "oci", "kubernetes", "github"):
            return part
    return ""


def _query_dir(f: Path) -> Path:
    p = f.parent
    while p.name != "test" and p.parent != p:
        p = p.parent
    return p.parent


def _select_kics(files, repo, src, rng):
    providers = set(src.get("providers") or [])
    by_query = defaultdict(list)
    for f in files:
        q = _query_dir(f)
        if providers and q.parent.name not in providers:
            continue
        name = f.name.lower()
        if name.startswith("negative") and not src.get("include_negative", True):
            continue
        by_query[q].append(f)
    queries = sorted(by_query)
    k = src.get("max_queries")
    if k and k < len(queries):
        queries = sorted(rng.sample(queries, k))
    per_q = src.get("max_files_per_query")
    sel = []
    for q in queries:
        fs = sorted(by_query[q])
        if per_q:
            pos = [f for f in fs if "positive" in str(f.relative_to(q)).lower()][:per_q]
            neg = [f for f in fs if "negative" in str(f.relative_to(q)).lower()][:per_q]
            fs = pos + neg
        sel.extend(fs)
    return sel


def _kics_meta(f: Path) -> dict:
    q = _query_dir(f)
    meta = {}
    mp = q / "metadata.json"
    if mp.exists():
        try:
            meta = json.loads(mp.read_text())
        except json.JSONDecodeError:
            pass
    relname = str(f.relative_to(q / "test")).lower()
    label = "positive" if "positive" in relname else "negative" if "negative" in relname else ""
    return {"kics_label": label, "kics_query": meta.get("queryName", q.name),
            "kics_category": meta.get("category", "")}


# ---------------------------------------------------------------- mutation

def _new_name(seed: int, unit: str, addr: str) -> str:
    return "res_" + hashlib.sha1(f"{seed}|{unit}|{addr}".encode()).hexdigest()[:8]


def mutate_text(text: str, renames: dict[str, str], rng: random.Random) -> str:
    text = hcl.strip_comments(text)
    for old, new in renames.items():
        t, n_old = old.split(".", 1)
        n_new = new.split(".", 1)[1]
        # HCL allows unquoted type/name labels (resource aws_vpc "main" {), so quotes are optional
        text = re.sub(r'(resource\s+"?' + re.escape(t) + r'"?\s+)"?' + re.escape(n_old) + r'"?(?=\s*\{)',
                      lambda m: m.group(1) + '"' + n_new + '"', text)
        text = re.sub(r"(?<![\w.\-])" + re.escape(t) + r"\." + re.escape(n_old) + r"(?![\w\-])",
                      f"{t}.{n_new}", text)
    blocks = hcl.top_level_blocks(text)
    if not blocks:
        return text
    chunks = [b.text for b in blocks]
    rng.shuffle(chunks)
    return "\n\n".join(chunks) + "\n"


def mutate(cfg: dict) -> None:
    src_root, dst_root = corpus_dir(cfg, "original"), corpus_dir(cfg, "mutated")
    if dst_root.exists():
        shutil.rmtree(dst_root)
    manifest = load_manifest(cfg)
    by_unit = defaultdict(list)
    for m in manifest:
        by_unit[m["unit_id"]].append(m)
    rng = random.Random(cfg["seed"])
    rename_map, failures = {}, []
    for unit, files in sorted(by_unit.items()):
        texts = {m["file_id"]: (src_root / m["file_id"]).read_text(encoding="utf-8", errors="replace")
                 for m in files}
        renames = {}
        try:
            for t in texts.values():
                for b in hcl.resource_blocks(t):
                    t_, n_ = b.address.split(".", 1)
                    renames[b.address] = f"{t_}.{_new_name(cfg['seed'], unit, b.address)}"
            out = {fid: mutate_text(t, renames, rng) for fid, t in texts.items()}
        except hcl.HCLError as e:
            # keep the unit consistent: copy unchanged, identity renames
            failures.append((unit, str(e)))
            out, renames = dict(texts), {}
        rename_map[unit] = renames
        for fid, t in out.items():
            dest = dst_root / fid
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(t, encoding="utf-8")
    write_json(path(cfg, "corpus") / "mutation_map.json", rename_map)
    print(f"[mutate] {len(manifest)} files -> {dst_root}; rename map in corpus/mutation_map.json")
    if failures:
        print(f"  {len(failures)} files could not be parsed and were copied unchanged:")
        for fid, e in failures:
            print(f"   - {fid}: {e}")
    print("  Optional: confirm equivalence with `terraform validate` per unit (see README).")
