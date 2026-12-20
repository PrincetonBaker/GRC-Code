# grc-coder

GRC-Coder is a small language model (Qwen3.5-4B, fine-tuned with LoRA) that
turns a control requirement into compliance as code, a test for that code, and a
NIST 800-53 Rev 5 mapping. Every answer has to pass a test harness before it
counts, in training and in evaluation.

This repo is at v0.1: the data pipeline, the test harnesses, and the first
training set (2,409 Rego pairs, every one passing its own tests) with a Colab
notebook to train on it. See [`train/`](train/README.md) and
[`data/pairs/rego/`](data/pairs/rego/README.md). Evaluation and the demo app
come next.

## Why I built this

I'm building small, private security models that run on a normal laptop, without 64 GB of RAM, a hosted service or any extra setup. GRC-Code is the first one. Policies, configs and audit evidence are sensitive, so a model that runs locally keeps that data on your own machine. It's also where I think security engineering is heading.

## Output types

| Type | What the model writes | What the harness checks |
|---|---|---|
| `rego` | OPA Rego policy for Terraform plans, with `test_` rules and plan fixtures | `opa fmt`, `opa check --strict`, `opa test`, each fixture gives the expected deny count |
| `python` | Checkov custom check, or a boto3 control test with moto tests | `ruff`, `bandit`, `pytest` with fake AWS credentials |
| `go` | AWS SDK for Go v2 control check with a fake-client test | `gofmt`, `go vet`, `go build`, `go test`, `gosec` |
| `mac` | `.mobileconfig` profile, `check.sh`, Intune-style `rules.json` | plist structure (unique UUIDs and identifiers, settings present), `shellcheck`, risky commands, rules schema, `plutil` and `check.sh` on a Mac |
| `windows` | Intune Policy CSP settings (OMA-URI), `discovery.ps1`, `rules.json`, Pester tests | OMA-URI shape and data type, rules schema, PowerShell parses, discovery prints one line of JSON with every setting, PSScriptAnalyzer and Pester on Windows |
| `linux` | Intune custom compliance `discovery.sh`, `rules.json`, `fix.sh` | `shellcheck`, risky commands, rules schema, then in Ubuntu 24.04 and Rocky 9 containers with no network: not compliant before the fix, compliant after, still compliant after a second fix, discovery run as a normal user |

Every sample also gets three common checks: `sample.yaml` matches the schema,
every control ID exists in 800-53 Rev 5 and isn't withdrawn, and there are no
secrets (cloud keys, private keys, tokens) in any file.

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
make setup          # Python tools
make data           # pull the public sources (about 117 MB, shallow and sparse)
make inventory      # build data/interim/*.jsonl
make self-test      # every harness on every sample
make test           # unit tests plus the self-test
```

You also need `opa`, `go` and `gosec`, `shellcheck`, and Docker (for the Linux
containers, and for PowerShell when `pwsh` isn't installed). A missing tool skips
its step; add `--strict` to make it fail instead. If Docker needs sudo, set
`GRC_DOCKER="sudo docker"`.

Check one sample:

```bash
python -m harness validate samples/linux/password_max_age -v
```

## Samples

Each output type has a golden sample that must pass and a broken sample that
must fail at a named step. The self-test proves each harness catches the kind of
mistake a model makes.

| Golden | Broken, and where it must fail |
|---|---|
| `rego/s3_public_access_block` | `rego/s3_public_access_block_always_passes`: a deny rule that never fires, caught by the tests and fixtures |
| `python/checkov_s3_public_access_block`, `python/boto3_s3_public_access_block` | `python/boto3_hardcoded_key`: an access key in the code, caught by the secret scan |
| `go/s3_public_access_block` | `go/s3_missing_block_passes`: treats a missing block as passing, caught by `go test` |
| `mac/screensaver_lock` | `mac/screensaver_duplicate_uuid`: payload reuses the profile UUID |
| `windows/machine_inactivity_limit` | `windows/bad_oma_uri`: malformed OMA-URI |
| `linux/password_max_age` | `linux/fix_comments_out`: the fix script doesn't fix, caught in both containers |

## Data

`scripts/pull_sources.py` pulls only openly licensed sources and records the
commit and license check for each in `data/manifest.json`. See
[`data/README.md`](data/README.md) for the list, licenses, and what was left out
on purpose.

| Source | License | Rows in the inventory |
|---|---|---|
| NIST OSCAL 800-53 Rev 5 | public domain, CC0 | 1,196 controls (1,014 active) |
| macOS Security Compliance Project | CC BY 4.0 | 471 rules, 364 mapped to 800-53 |
| ComplianceAsCode | BSD-3-Clause | 1,007 rules, 498 mapped to 800-53 |
| Trivy checks | MIT | 175 |
| KICS | Apache-2.0 | 340 |
| Checkov | Apache-2.0 | 365 |

Every 800-53 ID cited by an mSCP or ComplianceAsCode rule was checked against the
OSCAL catalog: none were unknown.

## Layout

```
data/       sources.yaml, manifest, licenses, reference IDs (raw/ and interim/ are rebuilt)
scripts/    pull_sources.py, build_inventory.py
harness/    the validators, schemas and CLI (python -m harness)
samples/    golden and broken examples for each output type
tests/      unit tests and the self-test
train/      weeks 3 to 5
eval/       week 6
app/        week 7 and later
```

## Roadmap

What comes next, in order, with no dates. Each phase starts when the one before it meets its exit check.

**Where it stands:** 2,409 tested Rego pairs (2,171 train, 238 test), six test harnesses, and v0.1 trained (a LoRA on Qwen3.5-4B, 1 epoch on a free Colab T4). Against the base model, v0.1 raised control mapping F1 from 0.67 to 0.94 when a control is named. Code tests passed 0 of 24 for both, because the model guesses Trivy input field paths and result messages. Details in [eval/results/v0.1](eval/results/v0.1).

### Phase 1: Make the code pass (v0.2)
- Put the Trivy input field paths and the expected result message in each prompt.
- Spot-check the 62 low-confidence control mappings in `mapping_review.csv`.
- Rebuild the pairs and retrain with the same notebook settings.
- **Exit check:** v0.2 passes more held-out code tests than the base model on the full 238-pair test set.

### Phase 2: Make it reliable
- Run the model inside an agent loop that retries with the test errors attached, and score with and without retries.
- Try a second epoch and a Gemma base to compare against Qwen.
- Grow the eval past 30 prompts so one answer doesn't swing the score.
- **Exit check:** a clear pass rate on the full test set that holds across two runs.

### Phase 3: Widen what it writes
- Add more output types from the existing data pulls: KICS queries for Terraform, Checkov checks and Sentinel policies.
- Add NIST 800-171 mapping alongside 800-53.
- **Exit check:** each new output type has its own harness and beats the base model.

### Phase 4: Ship the model
- Settle the name.
- Check the Qwen base license terms, then publish the adapter and a GGUF build on Hugging Face with a model card and the scores.
- **Exit check:** anyone can pull the model and reproduce the published scores.

### Phase 5: The local app
- One Go binary with embedded OPA that tests every answer before showing it.
- Model served through Ollama, with llama-server as the fallback.
- Releases built with GoReleaser for Linux, Mac and Windows.
- **Exit check:** a fresh machine goes from download to a tested policy in a few commands.

Scores for every version go in `eval/results`.

## License

Code in this repo is licensed under the [Apache License 2.0](LICENSE).

Data keeps the license of its source; see `data/licenses/` and the table above.
`train/tools/trivy-opa/main.go` follows trivy-checks' `cmd/opa` (MIT).
