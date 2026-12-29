"""LLM reviewer: call the Anthropic API per review unit, then normalize output."""
from __future__ import annotations

import json
import os
import re
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .common import (corpus_dir, load_manifest, norm_addr, norm_category, path,
                     read_json, write_csv, write_json)
from .scanners import FINDING_FIELDS, _safe, resource_index


def _units(cfg: dict) -> dict[str, list[str]]:
    units = defaultdict(list)
    for m in load_manifest(cfg):
        units[m["unit_id"]].append(m["file_id"])
    return {u: sorted(fs) for u, fs in sorted(units.items())}


def display_names(file_ids: list[str]) -> dict[str, str]:
    """file_id -> generic name shown to the model; real names like KICS positive1.tf give the answer away."""
    return {fid: f"f{i}.tf" for i, fid in enumerate(sorted(file_ids), 1)}


def build_user_message(cfg: dict, variant: str, file_ids: list[str]) -> str:
    names = display_names(file_ids)
    parts = ["Review the following Terraform files.\n"]
    for fid in sorted(file_ids):
        text = (corpus_dir(cfg, variant) / fid).read_text(encoding="utf-8", errors="replace")
        parts.append(f"### FILE: {names[fid]}\n```hcl\n{text.rstrip()}\n```\n")
    return "\n".join(parts)


def _out_dir(cfg: dict, variant: str, run: int) -> Path:
    d = path(cfg, "raw_runs") / "llm" / _safe(cfg["llm"]["model"]) / variant / f"run{run}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _call(client, cfg: dict, system: str, user: str) -> dict:
    lc = cfg["llm"]
    last_err = None
    for attempt in range(lc.get("max_retries", 5)):
        try:
            t0 = time.time()
            # streaming: the SDK refuses large max_tokens on non-streaming requests (HTTP timeout risk)
            with client.messages.stream(model=lc["model"], max_tokens=lc["max_tokens"], system=system,
                                        messages=[{"role": "user", "content": user}]) as stream:
                resp = stream.get_final_message()
            text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
            return {"raw_text": text, "seconds": round(time.time() - t0, 3), "stop_reason": resp.stop_reason,
                    "usage": {"input_tokens": resp.usage.input_tokens, "output_tokens": resp.usage.output_tokens},
                    "model_returned": resp.model, "error": None}
        except Exception as e:  # rate limits, overload, network
            last_err = repr(e)
            time.sleep(min(60, 2 ** attempt * 2))
    return {"raw_text": "", "seconds": None, "stop_reason": None, "usage": None, "error": last_err}


def run(cfg: dict, variants: list[str], runs: list[int] | None = None, limit: int | None = None) -> None:
    try:
        import anthropic
    except ImportError:
        raise SystemExit("pip install anthropic")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise SystemExit("Set ANTHROPIC_API_KEY")
    client = anthropic.Anthropic()
    system = (Path(cfg["_root"]) / cfg["llm"]["prompt"]).read_text()
    units = _units(cfg)
    runs = runs or list(range(1, cfg["llm"]["runs"] + 1))
    jobs = []
    for variant in variants:
        for r in runs:
            od = _out_dir(cfg, variant, r)
            for u, fids in list(units.items())[:limit]:
                dest = od / f"{_safe(u)}.json"
                if not dest.exists():
                    jobs.append((variant, r, u, fids, dest))
    print(f"[llm] {len(jobs)} calls to make (model={cfg['llm']['model']})")

    def work(job):
        variant, r, u, fids, dest = job
        user = build_user_message(cfg, variant, fids)
        res = _call(client, cfg, system, user)
        res.update({"unit_id": u, "variant": variant, "run": r, "files": fids, "model": cfg["llm"]["model"]})
        if res["error"] is None:
            write_json(dest, res)
        return job, res

    done = 0
    with ThreadPoolExecutor(max_workers=cfg["llm"].get("workers", 4)) as ex:
        for fut in as_completed([ex.submit(work, j) for j in jobs]):
            (variant, r, u, _, _), res = fut.result()
            done += 1
            status = "ERR " + res["error"][:80] if res["error"] else f"{res['seconds']}s"
            print(f"[llm] {done}/{len(jobs)} {variant} run{r} {u}: {status}")


# ------------------------------------------------------------ parsing

def parse_json_array(text: str):
    t = (text or "").strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t)
    try:
        v = json.loads(t)
        return v if isinstance(v, list) else None
    except json.JSONDecodeError:
        pass
    i, j = t.find("["), t.rfind("]")
    if i != -1 and j > i:
        try:
            v = json.loads(t[i:j + 1])
            return v if isinstance(v, list) else None
        except json.JSONDecodeError:
            return None
    return None


def normalize(cfg: dict, variants: list[str]) -> list[dict]:
    model = cfg["llm"]["model"]
    reviewer = "llm"
    lc = cfg["llm"]
    rows, usage = [], []
    for variant in variants:
        res_idx = resource_index(cfg, variant)
        base = path(cfg, "raw_runs") / "llm" / _safe(model) / variant
        for rd in sorted(base.glob("run*")):
            r = rd.name[3:]
            for f in sorted(rd.glob("*.json")):
                rec = read_json(f)
                findings = parse_json_array(rec["raw_text"])
                u = rec["usage"] or {}
                cost = None
                if lc.get("price_in_per_mtok") is not None and lc.get("price_out_per_mtok") is not None and u:
                    cost = (u["input_tokens"] * lc["price_in_per_mtok"] + u["output_tokens"] * lc["price_out_per_mtok"]) / 1e6
                usage.append({"variant": variant, "run": r, "unit_id": rec["unit_id"], "n_files": len(rec["files"]),
                              "input_tokens": u.get("input_tokens"), "output_tokens": u.get("output_tokens"),
                              "seconds": rec["seconds"], "cost_usd": cost, "parse_ok": findings is not None,
                              "stop_reason": rec.get("stop_reason"), "n_findings": len(findings or [])})
                by_name = {name: fid for fid, name in display_names(rec["files"]).items()}
                seen = set()
                for x in findings or []:
                    if not isinstance(x, dict):
                        continue
                    addr = norm_addr(str(x.get("resource", "")))
                    fid = by_name.get(Path(str(x.get("file", ""))).name)
                    if fid is None or addr not in res_idx.get(fid, set()):
                        fid = next((g for g in rec["files"] if addr in res_idx.get(g, set())), fid or rec["files"][0])
                    hallucinated = addr not in res_idx.get(fid, set())
                    cat = norm_category(str(x.get("category", ""))) or "other"
                    key = (fid, addr, cat)
                    if key in seen:
                        continue
                    seen.add(key)
                    rows.append({"reviewer": reviewer, "variant": variant, "run": r, "file_id": fid,
                                 "unit_id": rec["unit_id"], "resource_address": addr, "category": cat,
                                 "rule_id": "HALLUCINATED" if hallucinated else str(x.get("cwe", "")),
                                 "rule_name": "", "severity": str(x.get("severity", "")),
                                 "explanation": str(x.get("explanation", "")), "fix": str(x.get("fix", ""))})
    write_csv(path(cfg, "runs") / "findings_llm.csv", rows, FINDING_FIELDS)
    write_csv(path(cfg, "runs") / "llm_usage.csv", usage)
    bad = sum(1 for x in usage if not x["parse_ok"])
    hall = sum(1 for x in rows if x["rule_id"] == "HALLUCINATED")
    print(f"[normalize-llm] {len(rows)} findings from {len(usage)} calls; {bad} unparseable; "
          f"{hall} on non-existent resources (counted as false positives)")
    return rows
