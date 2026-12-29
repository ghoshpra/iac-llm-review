"""Offline tests: HCL lexer, mutation, statistics, and the full pipeline on tiny fake repos
with mocked scanner and LLM output. Run: python -m unittest discover tests -v"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iacreview import agreement, audit, corpus, figures, hcl, llm, scanners  # noqa: E402
from iacreview.common import apply_variant, load_config, norm_addr, read_csv, write_csv, write_json  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

TRICKY = r'''
# a comment with { brace
resource "aws_s3_bucket" "data" {
  bucket = "my-${var.env}-bucket" // trailing { comment
  acl    = "public-read"
  policy = <<EOF
{ "Statement": [ { "Effect": "Allow", "Principal": "*" } ] }
EOF
  tags = { Name = "x}y" }
}

/* block
   comment } */
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
    description = "${aws_s3_bucket.data.id} and $${literal}"
  }
  depends_on = [aws_s3_bucket.data]
}

variable "env" { default = "dev" }
'''

S3 = '''resource "aws_s3_bucket" "data" {
  bucket = "data"
  acl    = "public-read"   # public!
}

resource "aws_s3_bucket" "logs" {
  bucket = "logs"
}
'''
SG = '''resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "app" {
  ami                    = "ami-123"
  vpc_security_group_ids = [aws_security_group.web.id]
}
'''
KPOS = '''resource "aws_db_instance" "db" {
  storage_encrypted = false
  password          = "hunter2"
}
'''
KNEG = '''resource "aws_db_instance" "db" {
  storage_encrypted = true
}
'''


class TestHCL(unittest.TestCase):
    def test_blocks(self):
        bs = hcl.top_level_blocks(TRICKY)
        self.assertEqual([b.kind for b in bs], ["resource", "resource", "variable"])
        self.assertEqual([b.address for b in bs[:2]], ["aws_s3_bucket.data", "aws_security_group.web"])

    def test_strip_comments_keeps_strings(self):
        t = hcl.strip_comments(TRICKY)
        self.assertNotIn("a comment", t)
        self.assertNotIn("trailing", t)
        self.assertNotIn("block\n", t)
        self.assertIn('"x}y"', t)
        self.assertIn('"Principal": "*"', t)

    def test_mutate_renames_references(self):
        import random
        ren = {"aws_s3_bucket.data": "aws_s3_bucket.res_aaaa", "aws_security_group.web": "aws_security_group.res_bbbb"}
        out = corpus.mutate_text(TRICKY, ren, random.Random(1))
        self.assertNotIn("aws_s3_bucket.data", out)
        self.assertIn("aws_s3_bucket.res_aaaa.id", out)
        self.assertIn("depends_on = [aws_s3_bucket.res_aaaa]", out)
        self.assertIn('resource "aws_s3_bucket" "res_aaaa"', out)
        self.assertEqual(sorted(b.address for b in hcl.resource_blocks(out) if b.address),
                         sorted(ren.values()))

    def test_mutate_unquoted_labels(self):
        import random
        src = ('resource aws_iam_role "iam_for_eks" {\n  name = "x"\n}\n\n'
               'resource aws_iam_role_policy_attachment "a-b" {\n  role = aws_iam_role.iam_for_eks.name\n}\n')
        ren = {"aws_iam_role.iam_for_eks": "aws_iam_role.res_aaaa",
               "aws_iam_role_policy_attachment.a-b": "aws_iam_role_policy_attachment.res_bbbb"}
        out = corpus.mutate_text(src, ren, random.Random(1))
        self.assertNotIn("iam_for_eks", out)
        self.assertNotIn('"a-b"', out)
        self.assertEqual(sorted(b.address for b in hcl.resource_blocks(out)), sorted(ren.values()))

    def test_norm_addr(self):
        self.assertEqual(norm_addr("module.a.aws_s3_bucket.data[0]"), "aws_s3_bucket.data")
        self.assertEqual(norm_addr('resource "aws_s3_bucket" "data"'), "aws_s3_bucket.data")
        self.assertEqual(norm_addr("aws_s3_bucket.data.versioning"), "aws_s3_bucket.data")

    def test_parse_llm_json(self):
        self.assertEqual(llm.parse_json_array('```json\n[{"a":1}]\n```'), [{"a": 1}])
        self.assertEqual(llm.parse_json_array('Here: [{"a":1}] done'), [{"a": 1}])
        self.assertIsNone(llm.parse_json_array("no json"))


class TestStats(unittest.TestCase):
    def test_kappa_and_jaccard(self):
        self.assertEqual(agreement.cohen_kappa([1, 0, 1, 0], [1, 0, 1, 0]), 1.0)
        self.assertIsNone(agreement.cohen_kappa([0, 0], [0, 0]))  # no variation: undefined
        self.assertAlmostEqual(agreement.fleiss_kappa([[2, 1], [1, 2], [3, 0], [0, 3], [3, 0], [0, 3]]), 0.5556, places=4)
        self.assertEqual(agreement.jaccard({1, 2}, {2, 3}), 0.3333)
        self.assertIsNone(agreement.jaccard(set(), set()))

    def test_mcnemar_and_wilson(self):
        self.assertAlmostEqual(agreement.mcnemar_exact(0, 10), 0.001953125, places=6)
        lo, hi = agreement.wilson(0, 10)
        self.assertEqual(lo, 0.0)
        self.assertTrue(0 < hi < 0.35)

    def test_exclusion_terms(self):
        terms = ["versioning", "snapshot copy"]
        self.assertTrue(scanners.matches_exclusion("Ensure S3 bucket has VERSIONING enabled", terms))
        self.assertTrue(scanners.matches_exclusion("Ensure snapshot copy is encrypted", terms))
        self.assertFalse(scanners.matches_exclusion("Ensure access logging is enabled", terms))

    def test_holm_adjust(self):
        adj = agreement.holm_adjust([0.01, 0.04, 0.03])
        for got, want in zip(adj, [0.03, 0.06, 0.06]):
            self.assertAlmostEqual(got, want)
        self.assertEqual(agreement.holm_adjust([0.9, 0.8]), [1.0, 1.0])

    def test_audit_allocation(self):
        sizes = {"excluded": 200, "unencrypted": 83, "open_network": 63, "other": 48, "missing_logging": 45,
                 "broad_iam": 20, "public_storage": 19, "hardcoded_secret": 3}
        alloc = audit._allocate(sizes, 80)
        self.assertEqual(sum(alloc.values()), 80)
        self.assertEqual(alloc, {"excluded": 33, "unencrypted": 14, "open_network": 10, "other": 8,
                                 "missing_logging": 8, "broad_iam": 3, "public_storage": 3, "hardcoded_secret": 1})

    def test_kics_both_flagged(self):
        files = [{"kics_query": "q", "kics_label": "positive", "file_id": "p.tf", "target_category": "missing_logging",
                  "checkov": True},
                 {"kics_query": "q", "kics_label": "negative", "file_id": "n.tf", "target_category": "missing_logging",
                  "checkov": True}]
        scanner_rows = [{"reviewer": "checkov", "file_id": "p.tf", "rule_id": "CKV_1", "resource_address": "aws_x.a",
                         "category": "missing_logging"},
                        {"reviewer": "checkov", "file_id": "n.tf", "rule_id": "CKV_1", "resource_address": "aws_x.b",
                         "category": "missing_logging"},
                        {"reviewer": "checkov", "file_id": "n.tf", "rule_id": "CKV_2", "resource_address": "aws_x.c",
                         "category": "unencrypted"}]
        out = agreement.kics_both_flagged(files, scanner_rows)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["negative_findings"], "CKV_1 aws_x.b")
        self.assertTrue(out[0]["same_rule_on_both"])

    def test_disagreement_labels(self):
        sets = {("checkov", "original"): {("f", "aws_s3_bucket.a", "missing_logging"),
                                          ("f", "aws_s3_bucket.b", "open_network")}}
        scanner_rows = [{"reviewer": "trivy", "category": "missing_logging", "resource_address": "aws_s3_bucket.c"}]
        _, detail = agreement.rq2(sets, scanner_rows)
        labels = {d["resource_address"]: d["label"] for d in detail}
        self.assertEqual(labels, {"aws_s3_bucket.a": agreement.JUDGMENT, "aws_s3_bucket.b": agreement.COVERAGE})


def _git_repo(d: Path, files: dict):
    for rel, text in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    for args in (["init", "-q"], ["add", "."], ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", *args], cwd=d, check=True)


class TestPipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        tg, kx = self.tmp / "tg", self.tmp / "kx"
        _git_repo(tg, {"terraform/aws/s3.tf": S3, "terraform/aws/ec2.tf": SG})
        q = "assets/queries/terraform/aws/db_encryption"
        _git_repo(kx, {f"{q}/metadata.json": json.dumps({"queryName": "DB Instance Storage Not Encrypted", "category": "Encryption"}),
                       f"{q}/test/positive1.tf": KPOS, f"{q}/test/negative1.tf": KNEG})
        cfg_text = (ROOT / "config.yaml").read_text()
        cfg_text = cfg_text.replace("https://github.com/bridgecrewio/terragoat", f"file://{tg}")
        cfg_text = cfg_text.replace("https://github.com/Checkmarx/kics", f"file://{kx}")
        cfg_text = re.sub(r'(?m)^(\s*commit:\s*)"[0-9a-f]*"', r'\1""', cfg_text)  # real pins don't exist in fake repos
        work = self.tmp / "work"
        work.mkdir()
        (work / "config.yaml").write_text(cfg_text)
        shutil.copytree(ROOT / "prompts", work / "prompts")
        shutil.copytree(ROOT / "mappings", work / "mappings",
                        ignore=shutil.ignore_patterns("kics_query_map.csv", "rule_map_audit.csv"))
        self.cfg = load_config(work / "config.yaml")
        self.work = work

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fake_scanner(self, tool, variant, hits):
        """hits: list of (file_id, address, rule_id, rule_name)."""
        cdir = self.work / "corpus" / variant
        by_dir = {}
        for fid, addr, rid, name in hits:
            by_dir.setdefault(str(Path(fid).parent), []).append((fid, addr, rid, name))
        out = self.work / "runs" / "scanners" / tool / variant
        out.mkdir(parents=True, exist_ok=True)
        for d in scanners.scan_dirs(self.cfg, variant):
            target = cdir / d
            hs = by_dir.get(d, [])
            if tool == "checkov":
                output = {"check_type": "terraform", "results": {"failed_checks": [
                    {"check_id": rid, "check_name": name, "file_path": "/" + Path(fid).name,
                     "file_abs_path": str(cdir / fid), "resource": addr} for fid, addr, rid, name in hs]}}
            else:
                res = {}
                for fid, addr, rid, name in hs:
                    res.setdefault(Path(fid).name, []).append(
                        {"ID": rid, "Title": name, "Status": "FAIL", "Severity": "HIGH",
                         "CauseMetadata": {"Resource": addr}})
                output = {"Results": [{"Target": t, "Misconfigurations": m} for t, m in res.items()]}
            write_json(out / f"{scanners._safe(d)}.json",
                       {"dir": d, "target": str(target), "seconds": 1.0, "returncode": 1, "output": output})

    def _fake_llm(self, variant, run, unit, findings):
        d = self.work / "runs" / "llm" / scanners._safe(self.cfg["llm"]["model"]) / variant / f"run{run}"
        d.mkdir(parents=True, exist_ok=True)
        files = sorted(m["file_id"] for m in corpus.load_manifest(self.cfg) if m["unit_id"] == unit)
        write_json(d / f"{scanners._safe(unit)}.json",
                   {"unit_id": unit, "variant": variant, "run": run, "files": files, "model": "m",
                    "raw_text": "```json\n" + json.dumps(findings) + "\n```", "seconds": 2.0,
                    "usage": {"input_tokens": 1000, "output_tokens": 200}, "stop_reason": "end_turn", "error": None})

    def test_rule_audit(self):
        cfg = self.cfg
        audit.sample_rule_audit(cfg)
        path_ = self.work / "mappings" / "rule_map_audit.csv"
        rows = read_csv(path_)
        self.assertEqual(len(rows), 80)
        self.assertEqual(list(rows[0].keys()), audit.AUDIT_FIELDS)
        self.assertTrue(all(r["author_category"] == "" for r in rows))
        audit.sample_rule_audit(cfg)  # never overwrites labels
        self.assertEqual(len(read_csv(path_)), 80)
        mine = scanners.load_rule_map(cfg)
        for r in rows:
            r["author_category"] = mine[(r["tool"], r["rule_id"])]
        first = (rows[0]["tool"], rows[0]["rule_id"])
        rows[0]["author_category"] = "other" if mine[first] != "other" else "excluded"
        write_csv(path_, rows, audit.AUDIT_FIELDS)
        audit.rule_agreement(cfg)
        overall = read_csv(self.work / "results" / "rule_map_agreement.csv")[0]
        self.assertEqual(overall["pct_agreement"], "0.9875")  # 79 of 80

    def test_end_to_end(self):
        cfg = self.cfg
        corpus.fetch(cfg)
        man = corpus.load_manifest(cfg)
        self.assertEqual(len(man), 4)
        units = sorted({m["unit_id"] for m in man})
        self.assertEqual(units, ["kics/assets/queries/terraform/aws/db_encryption/test/negative1.tf",
                                 "kics/assets/queries/terraform/aws/db_encryption/test/positive1.tf",
                                 "terragoat/terraform/aws"])

        corpus.mutate(cfg)
        renames = json.loads((self.work / "corpus" / "mutation_map.json").read_text())
        tg = renames["terragoat/terraform/aws"]
        mut_s3 = (self.work / "corpus" / "mutated" / "terragoat/terraform/aws/s3.tf").read_text()
        self.assertNotIn("public!", mut_s3)
        self.assertIn(tg["aws_s3_bucket.data"].split(".")[1], mut_s3)
        mut_ec2 = (self.work / "corpus" / "mutated" / "terragoat/terraform/aws/ec2.tf").read_text()
        self.assertIn(tg["aws_security_group.web"] + ".id", mut_ec2)

        S3F, EC2F = "terragoat/terraform/aws/s3.tf", "terragoat/terraform/aws/ec2.tf"
        POS = "kics/assets/queries/terraform/aws/db_encryption/test/positive1.tf"
        NEG = "kics/assets/queries/terraform/aws/db_encryption/test/negative1.tf"
        # Checkov: public bucket, logs bucket (missing logging), open SG, unencrypted DB; a provider finding (dropped)
        ck = [(S3F, "aws_s3_bucket.data", "CKV_AWS_20", "S3 Bucket has an ACL defined which allows public READ access"),
              (S3F, "aws_s3_bucket.logs", "CKV_AWS_18", "Ensure the S3 bucket has access logging enabled"),
              (EC2F, "aws_security_group.web", "CKV_AWS_24", "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22"),
              (POS, "aws_db_instance.db", "CKV_AWS_16", "Ensure all data stored in the RDS is securely encrypted at rest"),
              (S3F, "provider.aws", "CKV_AWS_41", "Ensure no hard coded AWS access key"),
              (S3F, "aws_s3_bucket.data", "CKV_AWS_21", "Ensure all data stored in the S3 bucket have versioning enabled")]
        with open(self.work / "mappings" / "rule_map.csv", "a") as f:
            f.write("checkov,CKV_AWS_21,S3 versioning,excluded\n")
        self._fake_scanner("checkov", "original", ck)
        unit_of = {m["file_id"]: m["unit_id"] for m in man}
        mren = lambda f, a: renames[unit_of[f]].get(a, a)
        self._fake_scanner("checkov", "mutated", [(f, mren(f, a), r, n) for f, a, r, n in ck])
        tv = [(EC2F, "aws_security_group.web", "AVD-AWS-0107", "An ingress security group rule allows traffic from /0."),
              (POS, "aws_db_instance.db", "AVD-AWS-0080", "RDS encryption has not been enabled at a DB Instance level.")]
        self._fake_scanner("trivy", "original", tv)
        self._fake_scanner("trivy", "mutated", [(f, mren(f, a), r, n) for f, a, r, n in tv])

        fix = 'resource "aws_s3_bucket" "data" {\n  bucket = "data"\n  acl    = "private"\n}'
        tgf = [{"file": "f2.tf", "resource": "aws_s3_bucket.data", "category": "public_storage", "cwe": "CWE-732",
                "severity": "high", "explanation": "Public ACL.", "fix": fix},
               {"file": "f1.tf", "resource": "aws_security_group.web", "category": "open_network",
                "cwe": "CWE-284", "severity": "high", "explanation": "SSH open.", "fix": "n/a"},
               {"file": "f2.tf", "resource": "aws_lambda_function.ghost", "category": "other",
                "explanation": "hallucinated", "fix": ""}]
        posf = [{"file": "f1.tf", "resource": "aws_db_instance.db", "category": "hardcoded_secret",
                 "explanation": "password in code", "fix": ""}]
        for run in (1, 2, 3):
            self._fake_llm("original", run, "terragoat/terraform/aws", tgf if run != 3 else tgf[:1])
            self._fake_llm("original", run, POS, posf)
            self._fake_llm("original", run, NEG, [])
            mut = [{**x, "resource": tg.get(x["resource"], x["resource"])} for x in tgf[:1]]
            self._fake_llm("mutated", run, "terragoat/terraform/aws", mut)

        scanners.normalize(cfg, ["checkov", "trivy"], ["original", "mutated"])
        llm.normalize(cfg, ["original", "mutated"])
        msg = llm.build_user_message(cfg, "original", [POS])
        self.assertIn("### FILE: f1.tf", msg)
        self.assertNotIn("positive1.tf", msg)
        ghost = next(r for r in read_csv(self.work / "runs" / "findings_llm.csv")
                     if r["resource_address"] == "aws_lambda_function.ghost")
        self.assertEqual(ghost["file_id"], S3F)  # generic f2.tf mapped back to s3.tf
        sf = read_csv(self.work / "runs" / "findings_scanners.csv")
        self.assertFalse([r for r in sf if r["rule_id"] == "CKV_AWS_21"])  # excluded rule dropped
        ex = read_csv(self.work / "results" / "excluded_rules_summary.csv")
        totals = [int(r["findings_removed_total"]) for r in ex]
        self.assertEqual(totals, sorted(totals, reverse=True))
        self.assertEqual(next(r for r in ex if r["rule_id"] == "CKV_AWS_21")["findings_removed_total"], "2")

        agreement.run_all(cfg)
        ag = json.loads((self.work / "results" / "agreement.json").read_text())
        self.assertEqual(ag["n_resources"], 6)
        self.assertEqual(ag["llm_hallucinated_findings_excluded"], {"original": 2})  # ghost in 2 of 3 runs

        # RQ1: universe of 6 resources; flags per reviewer: checkov {s3.data, s3.logs, sg.web, db}, trivy {sg.web, db}, llm {s3.data, sg.web, db}
        pair = {r["comparison"]: r for r in ag["rq1"]["resource"]}
        self.assertEqual(pair["checkov vs trivy"]["pct_agreement"], 0.6667)
        self.assertEqual(pair["checkov vs trivy"]["cohen_kappa"], 0.4)
        self.assertEqual(pair["checkov vs llm"]["cohen_kappa"], 0.6667)
        self.assertEqual(pair["trivy vs llm"]["cohen_kappa"], 0.6667)
        self.assertEqual(pair[agreement.ALL3]["fleiss_kappa"], 0.5556)
        jac = {r["comparison"]: r["jaccard"] for r in ag["rq1"]["jaccard"]}
        self.assertEqual(jac, {"checkov vs trivy": 0.5, "checkov vs llm": 0.4,
                               "trivy vs llm": 0.25, agreement.ALL3: 0.2})

        # RQ2: checkov's logs-bucket finding and llm's db hardcoded_secret are unique; no other scanner covers them
        detail = read_csv(self.work / "results" / "agreement_disagreement_detail.csv")
        labels = {(r["reviewer"], r["resource_address"]): r["label"] for r in detail}
        self.assertEqual(labels, {("checkov", "aws_s3_bucket.logs"): agreement.COVERAGE,
                                  ("llm", "aws_db_instance.db"): agreement.COVERAGE})

        # RQ3: renaming changes nothing for the scanners; the mutated LLM run only reports one of its three findings
        rob = {(r["reviewer"], r["comparison"]): r["jaccard"] for r in ag["rq3"]}
        self.assertEqual(rob[("checkov", "original_vs_mutated")], 1.0)
        self.assertEqual(rob[("trivy", "original_vs_mutated")], 1.0)
        self.assertEqual(rob[("llm", "majority_original_vs_mutated")], 0.3333)
        self.assertEqual(rob[("llm", "run1_original_vs_mutated")], 0.3333)
        self.assertEqual(rob[("llm", "run3_original_vs_mutated")], 0.5)
        self.assertEqual(rob[("llm", "mean_original_vs_mutated_per_run")], 0.3889)
        self.assertEqual(rob[("llm", "run1_vs_run2")], 1.0)
        self.assertEqual(rob[("llm", "run1_vs_run3")], 0.6667)
        self.assertEqual(rob[("llm", "mean_pairwise_original_runs")], 0.7778)

        # RQ4: KICS query is unencrypted; checkov and trivy flag the positive file, the llm does not
        kics = {r["reviewer"]: r for r in read_csv(self.work / "results" / "agreement_kics.csv")}
        self.assertEqual((kics["checkov"]["detected"], kics["trivy"]["detected"], kics["llm"]["detected"],
                          kics["any_reviewer"]["detected"]), ("1", "1", "0", "1"))
        self.assertEqual((kics["checkov"]["negatives_with_same_category"], kics["llm"]["negatives_with_same_category"]),
                         ("0", "0"))
        self.assertEqual(kics["checkov"]["n_pairs"], "1")
        self.assertEqual((kics["checkov"]["discriminated"], kics["trivy"]["discriminated"],
                          kics["llm"]["discriminated"]), ("1", "1", "0"))
        self.assertEqual((kics["checkov"]["strict_discriminated"], kics["llm"]["strict_discriminated"]), ("1", "0"))
        self.assertEqual(kics["any_reviewer"]["discrimination_rate"], "")
        mc = {(r["a"], r["b"]): r for r in read_csv(self.work / "results" / "agreement_kics_mcnemar.csv")}
        self.assertEqual(mc[("checkov", "llm")]["a_only"], "1")
        dm = {(r["a"], r["b"]): r for r in read_csv(self.work / "results" / "agreement_kics_discrimination_mcnemar.csv")}
        self.assertEqual(len(dm), 3)
        self.assertEqual((dm[("checkov", "llm")]["a_only"], dm[("checkov", "llm")]["b_only"]), ("1", "0"))
        self.assertEqual(dm[("checkov", "llm")]["p_value"], "1.0")
        self.assertEqual(dm[("checkov", "llm")]["p_value_holm"], "1.0")
        qmap = read_csv(self.work / "mappings" / "kics_query_map.csv")
        self.assertEqual(qmap[0]["category"], "unencrypted")

        fpc = {(r["category"], r["reviewer"]): r for r in read_csv(self.work / "results" / "agreement_findings_per_category.csv")}
        self.assertEqual(fpc[("missing_logging", "checkov")]["unique"], "1")
        self.assertEqual(fpc[("open_network", "checkov")]["shared"], "1")

        figures.make(cfg)
        self.assertTrue((self.work / "results" / "figures" / "fig1_findings_per_category.pdf").exists())
        self.assertTrue((self.work / "results" / "figures" / "fig2_robustness_jaccard.pdf").exists())

        apply_variant(cfg, "keyword_scoped")
        scanners.normalize(cfg, ["checkov", "trivy"], ["original", "mutated"])
        vs = read_csv(self.work / "runs" / "keyword_scoped" / "findings_scanners.csv")
        self.assertFalse([r for r in vs if r["rule_id"] == "CKV_AWS_21"])  # excluded by the keyword 'versioning'
        self.assertTrue([r for r in vs if r["rule_id"] == "CKV_AWS_18"])  # access logging stays, classified by keyword
        self.assertTrue((self.work / "results" / "keyword_scoped" / "exclusion_terms.txt").exists())
        ex = read_csv(self.work / "results" / "keyword_scoped" / "excluded_rules_summary.csv")
        self.assertEqual(next(r for r in ex if r["rule_id"] == "CKV_AWS_21")["findings_removed_total"], "2")


if __name__ == "__main__":
    unittest.main()
