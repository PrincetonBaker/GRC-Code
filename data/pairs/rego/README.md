# Rego training pairs (v0.1)

2,409 chat-format pairs that link a NIST 800-53 Rev 5 control to a Rego policy
and its tests, built from the Trivy checks and KICS queries for AWS. Every
pair with code in its answer was run before it was kept: the answer's own
tests pass exactly as written.

| File | What it holds |
|---|---|
| `train.jsonl` | 2,171 pairs for training |
| `test.jsonl` | 238 held-out pairs: every check for 5 services (cloudwatch, ecs, elb, globalaccelerator, msk) the model never sees in training |
| `verify.json` | which upstream checks passed their own tests before any pair was built |
| `build_report.json` | counts: checks used, pairs per kind, what was dropped and why |
| `mapping_review.csv` | one row per check with its 800-53 mapping, low confidence first, with `ok (yes/no)` and `fix` columns for a human spot-check |

## Format

One JSON object per line: `messages` (system, user, assistant) and `meta`
(source, check ID, upstream path, service, resource, controls, mapping
confidence, severity and `variant`). Each prompt names the output it wants.

Five kinds of prompt per check (`meta.variant`):

| Variant | Prompt | Answer |
|---|---|---|
| `control` | an 800-53 control, its text, and the requirement | mapping, policy and tests |
| `plain` | the requirement in plain words | mapping, policy and tests |
| `resource` | the resource type and what must hold | mapping, policy and tests |
| `tests` | a policy | its tests |
| `mapping` | a policy | its 800-53 mapping with a reason per control |

Answers open with the mapping block, then each file in a fenced block named on
the line before it: `policy.rego` and `policy_test.rego` for Trivy, or
`query.rego`, `positive*.tf`, `negative*.tf` and `positive_expected_result.json`
for KICS.

## How it was checked

1. `train/verify_sources.py` runs every upstream check against its own tests
   (OPA with Trivy's builtins for Trivy; the KICS engine in Docker for KICS).
   Kept 155 of 175 Trivy checks (18 have no tests, 2 are deprecated) and 336 of
   340 KICS queries (4 disagree with their own expected results).
2. `train/build_rego_pairs.py` builds the pairs, drops anything over 4,096
   tokens (15), then runs every answer's own tests and drops the ones that fail
   (31, all KICS, where trimming test files to fit the length broke the
   expected results). 1,949 code answers were run; all kept ones pass.
3. A mutation check: 40 answers with their deny rules broken all failed, so the
   check catches a policy that never fires.

The 800-53 mappings come from keyword rules in `train/control_map.py`, with a
fallback to the KICS category: 429 checks are medium confidence, 62 are low.
The low ones are at the top of `mapping_review.csv`.

## Scoring a model

`train/score_rego.py predictions.jsonl --tests reference` runs each predicted
policy against the source project's own tests, which the model never saw for
the held-out services, and scores the mapping by precision and recall.

## Rebuild

```bash
make data                                  # pull sources
python train/verify_sources.py --trivy-opa PATH --docker "sudo docker"
python train/build_rego_pairs.py --trivy-opa PATH --docker "sudo docker"
```

Build `PATH` with `cd train/tools/trivy-opa && go build -o trivy-opa .` (OPA plus
Trivy's custom builtins). The KICS steps need Docker and `checkmarx/kics:latest`.

## Licenses

Built from Trivy checks (MIT, commit `5d3d34e0664a`) and KICS (Apache-2.0,
commit `79706294ea16`). Their license files are in `data/licenses/`.
