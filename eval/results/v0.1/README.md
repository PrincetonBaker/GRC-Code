# v0.1 scores (Dec 20, 2026)

Rego fine-tune of Qwen3.5-4B (16-bit LoRA, 1 epoch, 272 steps on a free Colab T4),
scored against the base model on 30 held-out prompts (6 of each kind) with:

```
python train/score_rego.py predictions_base.jsonl  --tests reference --trivy-opa PATH --out scores_base.json
python train/score_rego.py predictions_tuned.jsonl --tests reference --trivy-opa PATH --out scores_tuned.json
```

Sources pinned to the commits in data/manifest.json. As a check on the scorer,
the first 40 reference answers in data/pairs/rego/test.jsonl pass 40 of 40 with `--tests own`.

## Control mapping (F1)

| Prompt kind | Base | v0.1 |
|---|---|---|
| control | 0.673 | 0.941 |
| mapping | 0.160 | 0.444 |
| plain | 0.193 | 0.600 |
| resource | 0.243 | 0.303 |

## Code tests

| | Base | v0.1 |
|---|---|---|
| Passed | 0 of 24 | 0 of 24 |

The base model mostly left out the policy or test files. v0.1 writes runnable
policies whose reference tests run, but each answer still misses at least one test.
The misses come from details the prompt doesn't give: Trivy's input field paths
(for example `settings.containerinsightsenabled` on ECS) and the exact result
message the reference tests compare. Next step for v0.2: put the schema field
paths and the expected message in each prompt.

`scores_base.json` and `scores_tuned.json` list every failure with its reason.
