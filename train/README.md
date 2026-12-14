# train

Fine-tuning code for GRC-Coder (Qwen3.5-4B with a LoRA adapter).

| File | What it does |
|---|---|
| `verify_sources.py` | runs every Trivy check and KICS query against its own tests; writes `data/pairs/rego/verify.json` |
| `control_map.py` | maps a check to NIST 800-53 Rev 5 controls with keyword rules and a reason per control |
| `build_rego_pairs.py` | builds the Rego pairs, runs each answer's own tests and keeps only the ones that pass |
| `score_rego.py` | scores pairs or model predictions: code runs against tests, mapping by precision and recall |
| `train_rego_v0_1.ipynb` | Colab notebook: baseline answers, LoRA training on a free T4, tuned answers |
| `tools/trivy-opa/` | OPA with Trivy's custom builtins, needed to run Trivy checks |

The dataset and how it was checked: [`data/pairs/rego/README.md`](../data/pairs/rego/README.md).

## Training

Open `train_rego_v0_1.ipynb` in Colab
([link](https://colab.research.google.com/github/PrincetonBaker/GRC-Code/blob/main/train/train_rego_v0_1.ipynb)),
pick a T4 GPU and run all. It saves the adapter and both prediction files to
Google Drive, then scoring runs here:

```bash
python train/score_rego.py predictions_base.jsonl  --tests reference --trivy-opa PATH --out scores_base.json
python train/score_rego.py predictions_tuned.jsonl --tests reference --trivy-opa PATH --out scores_tuned.json
```

Unsloth advises against 4-bit QLoRA on Qwen3.5, so the notebook loads the model
in 16-bit and trains a rank-16 LoRA adapter; `LOAD_IN_4BIT = True` is the
fallback if a T4 runs out of memory.
