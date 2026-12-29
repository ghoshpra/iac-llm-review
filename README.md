# iac-llm-review

Experiment harness for **"Comparing LLM Reviewers with Rule-Based Scanners for Terraform Security"** (IntelliSecAI 2027).
It compares an LLM reviewer (Anthropic API) with Checkov and Trivy on TerraGoat, KICS test samples and mutated variants.
The study is an agreement study: there are no per-resource ground-truth labels.

## Setup (macOS)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
brew install trivy            # Trivy is a binary, not a pip package
export ANTHROPIC_API_KEY=...  # your key
python -m unittest discover tests -v   # offline self-test, should print OK
```

Edit `config.yaml`: set `llm.model` to the exact model ID you use, and the two `price_*_per_mtok` values from Anthropic's pricing page.

## Pipeline

The commands below run the default configuration (manual rule map, output in `results/`). To reproduce the headline, add `--variant keyword_scoped` to the `normalize`, `agreement` and `figures` commands; their output then goes to `results/keyword_scoped/`.

| Step | Command | What it does | Output |
|---|---|---|---|
| 1 | `python iacr.py fetch` | Clones TerraGoat + KICS at pinned commits, samples KICS queries (seeded), copies `.tf` files | `corpus/original/`, `corpus/manifest.csv`, `corpus/pins.json` |
| 1 | `python iacr.py mutate` | Renames resources (and their references), strips comments, shuffles blocks | `corpus/mutated/`, `corpus/mutation_map.json` |
| 2 | `python iacr.py scan` | Runs Checkov and Trivy on both variants (resumable) | `runs/scanners/` |
| 2 | `python iacr.py llm --variants original --runs 1 --limit 5` | Dry run on 5 units; check `runs/llm/.../*.json` | |
| 2 | `python iacr.py llm` | 3 runs × 2 variants (resumable; re-run to retry failures) | `runs/llm/`, `runs/llm_usage.csv` |
| 3 | `python iacr.py [--variant keyword_scoped] normalize` | Raw output → findings; writes the suggested rule→category map | `runs/findings_*.csv`, `rule_map_suggested.csv`, `excluded_rules_summary.csv` |
| 3 | *(you)* | Review `rule_map_suggested.csv`; copy corrected rows into `mappings/rule_map.csv`; run `normalize` again | |
| 4 | `python iacr.py [--variant keyword_scoped] agreement` | Agreement study RQ1–RQ4 and cost. First run also writes `mappings/kics_query_map.csv` | `agreement_*.csv`, `agreement.json`, `cost_latency.csv`, `kics_query_map_used.csv` |
| 4 | *(you)* | Check the `category` column of `mappings/kics_query_map.csv`, then run `agreement` again | |
| 4 | `python iacr.py audit` | Writes a blind audit sample of 80 rules once (proportional by category, seed 42). Scores your labels against the manual rule map | `mappings/rule_map_audit.csv`, `results/rule_map_agreement.csv` |
| 5 | `python iacr.py [--variant keyword_scoped] figures` | Fig. 1 and Fig. 2 at IEEE column width | `figures/*.pdf` |

## Where the paper's numbers come from

Headline: the keyword-scoped rule map. All paper numbers are in `results/keyword_scoped/`, except the rule-map audit, which compares your labels with the manual rule map in `results/`.

| Paper | File |
|---|---|
| Table I (corpus) | `corpus/manifest.csv` (133 TerraGoat + 168 KICS resources = 301) |
| RQ1 pairwise agreement (resource level) | `results/keyword_scoped/agreement_resource.csv` |
| RQ1 per-category agreement | `results/keyword_scoped/agreement_category.csv` |
| RQ1 Jaccard on (resource, category) sets | `results/keyword_scoped/agreement_jaccard.csv` |
| RQ2 disagreement counts by reviewer and resource type | `results/keyword_scoped/agreement_disagreement.csv` (detail: `agreement_disagreement_detail.csv`) |
| RQ3 robustness: scanners original vs. mutated; LLM run k vs. run k (mean), LLM run-to-run, majority as secondary | `results/keyword_scoped/agreement_robustness.csv` |
| Fig. 1 (findings per category, shared vs. unique) | `results/keyword_scoped/figures/fig1_findings_per_category.pdf` (source: `agreement_findings_per_category.csv`) |
| Fig. 2 (Jaccard original vs. mutated, LLM run-to-run reference) | `results/keyword_scoped/figures/fig2_robustness_jaccard.pdf` (source: `agreement_robustness.csv`) |
| Table IV (KICS detection, same-category findings on negatives, paired discrimination; Wilson CIs) | `results/keyword_scoped/agreement_kics.csv` |
| KICS McNemar tests on positives (exact p and Holm-adjusted p across the three pairs) | `results/keyword_scoped/agreement_kics_mcnemar.csv` |
| KICS McNemar tests on count-based discrimination (exact p and Holm-adjusted p) | `results/keyword_scoped/agreement_kics_discrimination_mcnemar.csv` |
| Excluded rules, sorted by findings they remove | `results/keyword_scoped/excluded_rules_summary.csv` |
| Queries where Checkov flags the target on both files: the rule IDs and resources behind each flag | `results/keyword_scoped/kics_both_flagged.csv` |
| KICS per-file outcomes (for checking the query map) | `results/keyword_scoped/agreement_kics_files.csv` |
| Cost and time per file | `results/keyword_scoped/cost_latency.csv` (LLM cost is per file per run) |
| All numbers in one file | `results/keyword_scoped/agreement.json` |
| Rule-map audit: your labels vs. the manual map, overall and per category | `mappings/rule_map_audit.csv` → `results/rule_map_agreement.csv` |

### Variants and sensitivity runs

| Run | Command | Folder |
|---|---|---|
| Manual rule map (default configuration) | `python iacr.py agreement` | `results/` |
| Keyword-only rule map: no scope exclusions | `--variant keyword_only` | `results/keyword_only/` |
| RQ4 sensitivity: keyword-scoped rule map with the original keyword-generated KICS map | `--variant keyword_scoped_keyword_kics` | `results/keyword_scoped_keyword_kics/` |
| Earlier keyword-only run with the original keyword KICS map (superseded by `results/keyword_only/`) | | `results/keyword_mapping/` |

## Design decisions

- **Unit of agreement** = resource (`TYPE.NAME` in one file). The universe is all resources in `corpus/original` (301: 133 TerraGoat, 168 KICS).
- **Match key** = (file, resource address, category). Used for Jaccard, unique findings and robustness.
- **Scope**: the agreement study uses the 6 named categories (`CORE_CATEGORIES`); `other` is excluded. `labels/codebook.md` defines what is in scope; the same rules are in the LLM prompt. Scanner rules for out-of-scope checks get category `excluded` in `rule_map.csv`, and `normalize` drops them and logs the count.
- **LLM reviewer** = majority vote across its 3 runs (a finding counts if at least 2 runs report it). LLM findings on resources that do not exist are not scored; they are counted in `agreement.json` (`llm_hallucinated_findings_excluded`).
- **Rule → category**: the manual run uses `mappings/rule_map.csv`, which overrides keyword classification of the rule title. The headline (keyword-scoped) run uses keyword classification plus the exclusion terms below.
- **Variants**: `python iacr.py --variant NAME <command>` runs a variant defined in `config.yaml`. Raw Checkov, Trivy and LLM output is shared in `runs/`; each variant writes its findings to its own `runs/` and `results/` folders. Keyword exclusions apply only to rules the rule map does not cover, so they have no effect on the manual run. The keyword-scoped term list is pre-specified and unchanged. Five of its 13 terms (cost, budget, availability zone, termination protection, snapshot copy) matched no rule name in this run. `replica` also matches "replication" rules, which are excluded on purpose as reliability/DR settings. All runs use the verified KICS map (`mappings/kics_query_map.csv`) except the sensitivity run, which uses `mappings/variants/kics_query_map_keyword.csv`. Each results folder records the map it used in `kics_query_map_used.csv`.
- **Rule-map audit**: 80 rules sampled proportionally across categories, including `excluded` (seed 42). Agreement is the overall percent and Cohen's κ; per category it is one-vs-rest percent and κ, so rare categories have few items and κ is often undefined.
- **RQ1**: resource-level flag = any core finding on the resource. Pairwise % agreement and Cohen's κ; Fleiss' κ across the three reviewers. Per-category κ = Fleiss' κ over the three reviewers for that category. κ is undefined (empty) when a rating has no variation.
- **RQ2**: a finding is *unique* when no other reviewer reports the same (resource, category). It is a `judgment_difference` when another scanner has a rule for the same category that fired on the same resource type anywhere in the original corpus; otherwise it is a `coverage_gap`. This is an approximation: the category match does not check whether the other rule would apply to this resource.
- **RQ3**: mutated findings are mapped back to original resource names with `corpus/mutation_map.json`, then compared as (file, resource, category) sets. Scanners: Jaccard(original, mutated). LLM: mean over k of Jaccard(original run k, mutated run k), compared with the mean pairwise Jaccard between its original runs. The majority-vote comparison is kept as a secondary row.
- **RQ4**: each KICS query has a target category from `mappings/kics_query_map.csv` (verified: 25 core, 5 other, 10 excluded). Queries whose target is not a core category are skipped and counted in `agreement.json`. Detection = target flagged on any resource in the positive file. Same-category findings on negatives = target flagged on the paired negative file. Paired discrimination (main) = share of queries where the reviewer reports more target-category findings on the positive file than on its paired negative (ties count as no). Strict discrimination (secondary) = flagged on the positive file and not on the paired negative. The any-reviewer row has detection and same-category-on-negatives only. Wilson 95% CIs; McNemar exact test on positives and on discrimination, with Holm adjustment across the three pairs.

## Not yet tested against real tools

There was no network access where this was built, so the parsers were tested against mocked output in the documented formats, not against live runs. On Day 2, check:

1. Checkov: `checkov -d corpus/original/terragoat/terraform/aws -o json --quiet | head` and confirm `results.failed_checks[].resource` and `file_abs_path` are there.
2. Trivy: `trivy config --format json corpus/original/terragoat/terraform/aws | head` and confirm `Results[].Misconfigurations[].CauseMetadata.Resource` is there.
3. KICS layout: `corpus/manifest.csv` should list `positive*.tf` and `negative*.tf` with `kics_query` filled in.

If a field name differs in your installed versions, the fix is in `iacreview/scanners.py` (`parse_checkov`, `parse_trivy`).

## Cutting scope if you fall behind

In `config.yaml`: lower `sources.kics.max_queries`; use `--tools checkov`.

## Note on paths

File paths stored in `runs/` are relative to the project root, so run all `python iacr.py ...` commands from this folder.
