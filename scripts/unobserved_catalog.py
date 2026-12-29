#!/usr/bin/env python3
"""Unobserved-rule catalog check for the coverage gaps of one run.

A coverage gap is a finding that only one reviewer reports and that no other scanner rule explains
(no rule of the other scanner fired on the same resource type and category). For each coverage gap
this asks whether the other scanner's full rule catalog has a rule for the same service and category.
A match makes the gap "unobserved" (the rule exists but did not fire here); no match leaves a true
coverage gap.

Checkov: exact, from `checkov --list` (each check declares the resource types it applies to).
Trivy: approximate. Trivy's Rego rules name a provider and a service, not resource types, so an alias
table maps Terraform resource types to services. This over-matches (for example an S3 object matches
bucket rules), so the unobserved counts for Trivy are an upper bound.

Usage, from the repo root:
  .venv/bin/python scripts/unobserved_catalog.py                    # AI-assisted run (results/)
  .venv/bin/python scripts/unobserved_catalog.py --variant keyword_scoped
Needs the run's agreement_disagreement_detail.csv (run `agreement` first). Writes unobserved_catalog.csv
next to it. Trivy's policy bundle is read from its cache (TRIVY_CACHE_DIR, default ~/Library/Caches/trivy).
"""
import argparse
import collections
import csv
import glob
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from iacreview.common import apply_variant, classify, load_config, path, read_csv, write_csv  # noqa: E402
from iacreview.scanners import load_rule_map, matches_exclusion  # noqa: E402

PREFIX = {"aws_": "aws", "azurerm_": "azure", "google_": "google"}
ALIAS = {
    "aws": {"instance": "ec2", "security_group": "ec2", "vpc": "ec2", "subnet": "ec2", "network_acl": "ec2", "ebs": "ec2",
            "eip": "ec2", "launch_configuration": "ec2", "launch_template": "ec2", "db": "rds", "rds": "rds", "elb": "elb",
            "lb": "elb", "alb": "elb", "elasticsearch": "elasticsearch", "s3": "s3", "iam": "iam", "kms": "kms",
            "redshift": "redshift", "cloudfront": "cloudfront", "cloudtrail": "cloudtrail", "lambda": "lambda", "sqs": "sqs",
            "sns": "sns", "dynamodb": "dynamodb", "elasticache": "elasticache", "neptune": "neptune", "ecr": "ecr", "ecs": "ecs",
            "eks": "eks", "msk": "msk", "emr": "emr", "apigateway": "apigateway"},
    "azure": {"storage_account": "storage", "storage": "storage", "mssql": "sql", "sql": "sql", "mysql": "database",
              "postgresql": "database", "mariadb": "database", "key_vault": "keyvault", "keyvault": "keyvault",
              "virtual_machine": "compute", "linux_virtual_machine": "compute", "windows_virtual_machine": "compute",
              "managed_disk": "compute", "network_security": "network", "network_interface": "network",
              "virtual_network": "network", "subnet": "network", "public_ip": "network", "app_service": "appservice",
              "kubernetes_cluster": "container", "container_registry": "container", "monitor": "monitor",
              "log_analytics": "monitor", "security_center": "security-center"},
    "google": {"storage": "storage", "compute": "compute", "sql": "sql", "container": "gke", "kms": "kms"},
}
GAP_OTHERS = {"checkov": ["trivy"], "trivy": ["checkov"], "llm": ["checkov", "trivy"]}
FIELDS = ["reviewer", "file_id", "resource_address", "category", "matched_by", "catalog_rules", "unobserved"]


def category_fn(cfg):
    """Same rule as the pipeline: rule map first, then exclusion terms (if enabled), then keywords."""
    rule_map = load_rule_map(cfg)
    terms = [t.lower() for t in cfg["scope_exclusion_terms"]] if cfg["use_exclusion_terms"] else []

    def cat(tool, rule_id, title):
        c = rule_map.get((tool, rule_id))
        if c:
            return c
        if terms and matches_exclusion(title, terms):
            return "excluded"
        return classify(title)
    return cat


def checkov_catalog():
    exe = os.path.join(os.path.dirname(sys.executable), "checkov")
    out = subprocess.run([exe, "--list", "--framework", "terraform"], capture_output=True, text=True).stdout
    rows = []
    for line in out.splitlines():
        if not line.startswith("|"):
            continue
        c = [x.strip() for x in line.split("|")][1:-1]
        if len(c) < 5 or c[0] in ("", "Id") or c[0].startswith("-"):
            continue
        _, cid, typ, entity, policy = c[:5]
        if typ == "resource":
            rows.append((entity, cid, policy))
    if not rows:
        raise SystemExit("checkov --list returned no resource checks; is checkov installed in .venv?")
    return rows


def trivy_catalog():
    cache = os.path.expanduser(os.environ.get("TRIVY_CACHE_DIR", "~/Library/Caches/trivy"))
    files = glob.glob(os.path.join(cache, "policy/content/policies/cloud/**/*.rego"), recursive=True)
    if not files:
        raise SystemExit(f"no Trivy policy bundle under {cache}; run one Trivy misconfig scan or set TRIVY_CACHE_DIR")
    rows = []
    for p in files:
        title = prov = svc = tid = None
        for line in open(p, errors="replace"):
            if line.startswith("package "):
                break
            m = re.match(r'^#\s+title:\s*"?(.*?)"?$', line)
            if m and title is None:
                title = m.group(1)
            m = re.match(r"^#\s+provider:\s*(\S+)$", line)
            if m and prov is None:
                prov = m.group(1)
            m = re.match(r"^#\s+service:\s*(\S+)$", line)
            if m and svc is None:
                svc = m.group(1)
            m = re.match(r"^#\s+id:\s*(\S+)$", line)
            if m and tid is None:
                tid = m.group(1)
        if prov and svc and title:
            rows.append((prov, svc.replace("-", "_"), tid, title))
    return rows


def trivy_services(resource_type):
    for pre, prov in PREFIX.items():
        if resource_type.startswith(pre):
            suffix = resource_type[len(pre):]
            return prov, {svc for key, svc in ALIAS[prov].items() if suffix == key or suffix.startswith(key + "_")}
    return None, set()


def matched_rules(other, resource_type, category, cat, ck, tv):
    if other == "checkov":
        return [cid for ent, cid, pol in ck if ent == resource_type and cat("checkov", cid, pol) == category]
    prov, svcs = trivy_services(resource_type)
    if not prov:
        return []
    return sorted({tid or title for p, s, tid, title in tv
                   if p == prov and s in svcs and cat("trivy", tid, title) == category})


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--variant", default=None, help="run a variant from config.yaml (default: AI-assisted run)")
    a = ap.parse_args()
    cfg = load_config()
    if a.variant:
        apply_variant(cfg, a.variant)
    cat = category_fn(cfg)
    ck, tv = checkov_catalog(), trivy_catalog()
    gaps = [r for r in read_csv(path(cfg, "results") / "agreement_disagreement_detail.csv")
            if r["label"] == "coverage_gap"]
    rows, counts = [], collections.Counter()
    for g in gaps:
        rv, rtype, category = g["reviewer"], g["resource_address"].split(".")[0], g["category"]
        hits = {o: matched_rules(o, rtype, category, cat, ck, tv) for o in GAP_OTHERS[rv]}
        by = [o for o in GAP_OTHERS[rv] if hits[o]]
        counts[(rv, "gaps")] += 1
        counts[(rv, "unobserved")] += bool(by)
        rows.append({"reviewer": rv, "file_id": g["file_id"], "resource_address": g["resource_address"],
                     "category": category, "matched_by": "; ".join(by),
                     "catalog_rules": "; ".join(f"{o}:{rid}" for o in by for rid in hits[o]),
                     "unobserved": "yes" if by else "no"})
    out = path(cfg, "results") / "unobserved_catalog.csv"
    write_csv(out, rows, FIELDS)
    print(f"unobserved-rule catalog check ({a.variant or 'AI-assisted'} run)")
    for rv in ["checkov", "trivy", "llm"]:
        gaps_n, unobs = counts[(rv, "gaps")], counts[(rv, "unobserved")]
        print(f"  {rv:8} coverage gaps {gaps_n:3} | unobserved (catalog has a rule) {unobs:3} | "
              f"true coverage gap {gaps_n - unobs:3}")
    print(f"  -> {out}")


if __name__ == "__main__":
    main()
