"""Shared config, paths, categories and small helpers."""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

CATEGORIES = [
    "open_network",       # 0.0.0.0/0 ingress, open SSH/RDP, public IPs, permissive firewall
    "unencrypted",        # storage or transit without encryption / weak TLS / no CMK
    "public_storage",     # public buckets, blobs, snapshots, anonymous access
    "broad_iam",          # wildcard actions/resources, admin roles, over-privileged accounts
    "missing_logging",    # logging, monitoring, audit trails, flow logs disabled
    "hardcoded_secret",   # passwords, keys, tokens in code
    "other",              # anything else security-relevant
]
CORE_CATEGORIES = [c for c in CATEGORIES if c != "other"]  # headline scope

# Ordered: first match wins. Review the generated rule map; this is only a starting point.
KEYWORDS = [
    ("hardcoded_secret", ["hard-coded", "hardcoded", "secret", "password", "credential", "access key", "private key"]),
    ("open_network", ["0.0.0.0", "::/0", "ingress", "security group", "ssh", "rdp", "port ", "public ip",
                      "firewall", "network acl", "cidr", "internet", "network security group"]),
    ("unencrypted", ["encrypt", "kms", "cmk", "cmek", "customer managed key", "tls", "ssl", "https",
                     "at rest", "in transit", "cipher"]),
    ("missing_logging", ["logging", "log ", "logs", "monitor", "audit", "trail", "flow log", "tracing",
                         "alarm", "alert"]),
    ("public_storage", ["public", "anonymous", "acl", "publicly"]),
    ("broad_iam", ["iam", "wildcard", "privilege", "admin", "role", "policy", "permission",
                   "service account", "full access", "*"]),
]


def classify(text: str) -> str:
    t = (text or "").lower()
    for cat, words in KEYWORDS:
        if any(w in t for w in words):
            return cat
    return "other"


def load_config(path: str | Path | None = None) -> dict:
    p = Path(path) if path else ROOT / "config.yaml"
    with open(p) as f:
        cfg = yaml.safe_load(f)
    cfg["_root"] = str(p.resolve().parent)
    return cfg


def apply_variant(cfg: dict, name: str) -> None:
    v = cfg["variants"].get(name)
    if v is None:
        raise SystemExit(f"unknown variant {name!r}; choose from {sorted(cfg['variants'])}")
    cfg["mappings"]["rule_map"] = v["rule_map"]
    cfg["mappings"]["rule_map_suggested"] = f"{v['results']}/rule_map_suggested.csv"
    if "kics_query_map" in v:
        cfg["mappings"]["kics_query_map"] = v["kics_query_map"]
    cfg["paths"]["results"], cfg["paths"]["runs"] = v["results"], v["runs"]
    cfg["use_exclusion_terms"] = v["use_exclusion_terms"]


def path(cfg: dict, key: str) -> Path:
    p = Path(cfg["_root"]) / cfg["paths"][key]
    p.mkdir(parents=True, exist_ok=True)
    return p


def read_csv(p: Path) -> list[dict]:
    if not Path(p).exists():
        return []
    with open(p, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write_csv(p: Path, rows: list[dict], fields: list[str] | None = None) -> None:
    Path(p).parent.mkdir(parents=True, exist_ok=True)
    fields = fields or (list(rows[0].keys()) if rows else [])
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def write_json(p: Path, obj) -> None:
    Path(p).parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)


def read_json(p: Path):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


_IDX = re.compile(r"\[[^\]]*\]")
_HDR = re.compile(r'resource\s+"?([\w-]+)"?\s+"?([\w-]+)"?')


def norm_addr(s: str) -> str:
    """Normalize a resource reference to TYPE.NAME."""
    s = (s or "").strip().strip("`'\" ")
    m = _HDR.search(s)
    if m:
        return f"{m.group(1)}.{m.group(2)}"
    s = _IDX.sub("", s)
    s = re.sub(r"^(module\.[\w-]+\.)+", "", s)
    s = re.sub(r"^resource\.", "", s)
    parts = s.split(".")
    if len(parts) >= 2 and parts[0] != "data":
        return f"{parts[0]}.{parts[1]}"
    return s


def norm_category(c: str) -> str:
    c = (c or "").strip().lower().replace(" ", "_").replace("-", "_")
    return c if c in CATEGORIES else ("" if c in ("", "none", "clean", "no_issue") else "other")


def load_manifest(cfg: dict) -> list[dict]:
    return read_csv(path(cfg, "corpus") / "manifest.csv")


def corpus_dir(cfg: dict, variant: str) -> Path:
    return path(cfg, "corpus") / variant
