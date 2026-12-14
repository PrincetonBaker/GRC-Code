"""Build the Rego training pairs for GRC-Coder v0.1.

Input: the Trivy checks and KICS queries that passed their own tests
(data/pairs/rego/verify.json, from train/verify_sources.py) and the NIST
800-53 Rev 5 catalog (data/interim/oscal_80053_controls.jsonl).

Each verified check gives five pairs in chat format:
  control   control ID and text in, policy plus tests out
  plain     a plain-language requirement in, mapping plus policy plus tests out
  resource  the AWS service or Terraform resource and the setting in, same out
  tests     the policy in, its tests out
  mapping   the policy in, its 800-53 mapping out

The held-out test set is whole services (S3, RDS, ...), picked at random with a
fixed seed, so the model is never scored on a near-copy of a training pair.

Writes data/pairs/rego/{train,test}.jsonl, mapping_review.csv and
build_report.json. Before writing, every pair's answer is run exactly as written
(train/score_rego.py, own tests) and pairs that fail are dropped.

Usage: python train/build_rego_pairs.py --trivy-opa PATH [--docker "sudo docker"]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import re
import shlex
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from control_map import map_controls  # noqa: E402
from score_rego import run as run_tests  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data/pairs/rego"
TRIVY = ROOT / "data/raw/trivy-checks"
KICS = ROOT / "data/raw/kics"

SEED = 20261214
TEST_TARGET = (195, 260)        # pairs held out, about 200
MAX_TOKENS = 4096               # training context
CHARS_PER_TOKEN = 3.0           # conservative for code; the notebook rechecks with the real tokenizer

SYSTEM = (
    "You are GRC-Coder. You turn security and compliance requirements into tested compliance as code "
    "for AWS and Terraform, and you map checks to NIST SP 800-53 Rev 5 controls. Give the control "
    "mapping first, one control per line with a short reason. Then give the code in fenced blocks: "
    "the policy first, then its tests. Only cite controls that exist in 800-53 Rev 5."
)

TRIVY_FORMAT = ("a Trivy check in Rego (rego.v1, package builtin.aws.<service>.<id>, a deny rule that "
                "returns results from result.new) with an opa test file")
KICS_FORMAT = ("a KICS query in Rego (package Cx, CxPolicy rules over Terraform documents) with a "
               "positive.tf that must be flagged, a negative.tf that must not, and the expected results")


# ---------------------------------------------------------------- helpers
def pick(options: list[str], key: str) -> str:
    """Stable choice, so a rebuild gives the same wording."""
    h = int(hashlib.sha256(key.encode()).hexdigest(), 16)
    return options[h % len(options)]


def tokens(*texts: str) -> int:
    return int(sum(len(t) for t in texts) / CHARS_PER_TOKEN) + 16


def clean_statement(text: str, limit: int = 420) -> str:
    text = re.sub(r"\{\{\s*insert: param,[^}]*\}\}", "[organization-defined value]", text)
    text = re.sub(r"\[([^\]]+)\]\(#[^)]*\)", r"\1", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        cut = text[:limit].rsplit(" ", 1)[0]
        text = cut.rstrip(",;:") + " ..."
    return text


def one_line(text: str) -> str:
    text = re.sub(r"https?://\S+", "", text or "")
    text = re.sub(r"\s+", " ", text).strip()
    return text.rstrip(".") + "." if text else ""


def mapping_block(m: dict, catalog: dict) -> str:
    lines = [f"- {cid} {catalog[cid]['title']}: {m['reasons'][cid]}." for cid in m["controls"]]
    return "NIST 800-53 Rev 5 controls:\n" + "\n".join(lines)


def fence(lang: str, name: str, body: str) -> str:
    return f"{name}\n```{lang}\n{body.rstrip()}\n```"


# ---------------------------------------------------------------- sources
def load_catalog() -> dict:
    rows = [json.loads(line) for line in open(ROOT / "data/interim/oscal_80053_controls.jsonl")]
    return {r["id"]: r for r in rows}


def trivy_items(verify: dict) -> list[dict]:
    inv = {r["path"]: r for r in map(json.loads, open(ROOT / "data/interim/trivy_checks.jsonl"))}
    items = []
    for v in verify["trivy"]:
        if v["status"] != "kept":
            continue
        path = "trivy-checks/" + v["path"]
        row = inv.get(path)
        if row is None:
            raise SystemExit(f"{path} is verified but not in the inventory; run make inventory")
        check = TRIVY / v["path"]
        items.append({
            "source": "trivy-checks",
            "source_id": row["id"],
            "service": row["service"],
            "resource": f"AWS {row['service']}",
            "title": one_line(row["title"]),
            "description": one_line(row["description"]),
            "action": one_line(row.get("recommended_action", "")),
            "category": None,
            "severity": row["severity"],
            "files": [("rego", "policy.rego", check.read_text()),
                      ("rego", "policy_test.rego", check.with_name(check.stem + "_test.rego").read_text())],
            "format": TRIVY_FORMAT,
            "kind": "Trivy check",
            "path": path,
            "tests": v["tests"],
        })
    return items


# Terraform resource prefix -> service name used by Trivy, so both sources group together.
SERVICE_ALIASES = {
    "db": "rds", "rds": "rds", "alb": "elb", "lb": "elb", "elb": "elb", "load": "elb", "default": "ec2",
    "instance": "ec2", "security": "ec2", "eip": "ec2", "ebs": "ec2", "ami": "ec2", "launch": "ec2",
    "vpc": "ec2", "subnet": "ec2", "route": "ec2", "flow": "ec2", "network": "ec2", "autoscaling": "ec2",
    "elasticsearch": "elasticsearch", "opensearch": "elasticsearch", "docdb": "documentdb",
    "managed": "kms", "access": "iam", "identitystore": "iam", "ssoadmin": "iam", "organizations": "iam",
    "api": "apigateway", "apigatewayv2": "apigateway", "cloudwatch": "cloudwatch", "route53": "route53",
}


def kics_resources(query: str) -> list[str]:
    found = re.findall(r"resource\s*\.\s*(aws_[a-z0-9_]+)|resource\s*\[\s*\"(aws_[a-z0-9_]+)\""
                       r"|\"(aws_[a-z0-9_]+)\"", query)
    names = [a or b or c for a, b, c in found]
    return [n for n, _ in Counter(names).most_common()]


def kics_service(resource: str) -> str:
    parts = resource.split("_")
    head = parts[1] if len(parts) > 1 else resource
    return SERVICE_ALIASES.get(head, head)


def kics_items(verify: dict) -> list[dict]:
    items = []
    for v in verify["kics"]:
        if v["status"] != "kept":
            continue
        qdir = KICS / v["path"]
        meta = json.loads((qdir / "metadata.json").read_text())
        query = (qdir / "query.rego").read_text()
        resources = kics_resources(query) or ["aws_" + qdir.name]
        test = qdir / "test"
        files = [("rego", "query.rego", query)]
        tests = []
        for p in sorted(test.glob("positive*.tf")) + sorted(test.glob("negative*.tf")):
            tests.append(("hcl", p.name, p.read_text()))
        exp_name = "positive_expected_result.json"
        expected = ("json", exp_name, (test / exp_name).read_text())
        items.append({
            "source": "kics",
            "source_id": meta["id"],
            "service": kics_service(resources[0]),
            "resource": resources[0],
            "title": one_line(meta["queryName"]),
            "description": one_line(meta.get("descriptionText", "")),
            "action": "",
            "category": meta.get("category"),
            "severity": meta["severity"],
            "files": files,
            "test_files": tests,
            "expected": expected,
            "format": KICS_FORMAT,
            "kind": "KICS query",
            "path": "kics/" + v["path"],
            "tests": v["positive_files"] + v["negative_files"],
        })
    return items


# ---------------------------------------------------------------- pairs
def answer_files(item: dict, budget_tokens: int) -> tuple[list[tuple[str, str, str]], int]:
    """Files to show in the answer, trimmed to fit. Returns (files, test files left out)."""
    files = list(item["files"])
    if item["source"] != "kics":
        return files, 0
    pos = [f for f in item["test_files"] if f[1].startswith("positive")]
    neg = [f for f in item["test_files"] if f[1].startswith("negative")]
    chosen = files + [pos[0], neg[0]] if neg else files + [pos[0]]
    # expected results only list the positive files we show
    expected = json.loads(item["expected"][2])
    for extra in pos[1:] + neg[1:]:
        if tokens(*(f[2] for f in chosen), extra[2], item["expected"][2]) > budget_tokens:
            break
        chosen.append(extra)
    shown_pos = [f[1] for f in chosen if f[1].startswith("positive")]
    if all(e.get("fileName") for e in expected) or len(pos) == 1:
        exp = [e for e in expected if (e.get("fileName") or pos[0][1]) in shown_pos]
    elif len(shown_pos) == len(pos):
        exp = expected
    else:
        exp = None  # unnamed results across files we cut: leave the expected results out
    out = chosen + ([("json", "positive_expected_result.json", json.dumps(exp, indent=2))] if exp else [])
    return out, len(item["test_files"]) - len([f for f in chosen if f[0] == "hcl"])


def code_answer(item: dict, m: dict, catalog: dict, files: list) -> str:
    parts = [mapping_block(m, catalog)]
    for lang, name, body in files:
        parts.append(fence(lang, name, body))
    return "\n\n".join(parts)


def prompts(item: dict, m: dict, catalog: dict) -> dict[str, str]:
    key = item["path"]
    ctl = m["controls"][0]
    c = catalog[ctl]
    statement = clean_statement(c["statement"])
    trivy_id = (f" Use the Trivy check ID {item['source_id']}." if item["source"] == "trivy-checks" else "")
    req = item["description"] or item["title"]
    out_type = f"Output type: rego ({item['kind']})."

    control_p = pick([
        "Enforce NIST 800-53 Rev 5 {ctl} ({title}) for {res}. Control text: \"{stmt}\" "
        "Requirement: {req} Write {fmt}.{tid}",
        "Control: {ctl} {title}. \"{stmt}\"\nImplement this for {res} as {fmt}. The check should catch "
        "this: {req}{tid}",
        "We need evidence for {ctl} ({title}) on {res}. {req} Write {fmt}.{tid}",
    ], key + "c").format(fmt=item["format"], ctl=ctl, title=c["title"], stmt=statement, res=item["resource"],
                         req=req, tid=trivy_id)

    plain_req = item["action"] or item["title"]
    plain_p = pick([
        "{req} Write {fmt} for this, and tell me which NIST 800-53 Rev 5 controls it supports.{tid}",
        "Policy requirement: {title} {req}\nTurn it into {fmt}, with the 800-53 mapping.{tid}",
        "Our security standard says: \"{title}\" Write {fmt} that flags violations, and map it to "
        "800-53 Rev 5.{tid}",
    ], key + "p").format(req=plain_req, title=item["title"], fmt=item["format"], tid=trivy_id)

    res_p = pick([
        "Write {fmt} for {res}. Flag it when this is not met: {title} Severity: {sev}.{tid}",
        "Resource: {res}\nSetting to enforce: {title}\nWrite {fmt} and map it to NIST 800-53 Rev 5.{tid}",
        "Give me a guardrail for {res}: {desc} Format: {fmt}.{tid}",
    ], key + "r").format(fmt=item["format"], res=item["resource"], title=item["title"], sev=item["severity"],
                         desc=req, tid=trivy_id)

    return {"control": f"{out_type}\n{control_p}", "plain": f"{out_type}\n{plain_p}",
            "resource": f"{out_type}\n{res_p}"}


def build_pairs(item: dict, m: dict, catalog: dict, report: Counter) -> list[dict]:
    pairs = []
    ps = prompts(item, m, catalog)
    longest_prompt = max(len(p) for p in ps.values())
    budget = MAX_TOKENS - tokens(SYSTEM, "x" * longest_prompt, mapping_block(m, catalog))
    files, left_out = answer_files(item, budget)
    answer = code_answer(item, m, catalog, files)
    if left_out:
        report["kics test files left out of answers for length"] += left_out
    meta = {"source": item["source"], "source_id": item["source_id"], "path": item["path"],
            "service": item["service"], "resource": item["resource"], "controls": m["controls"],
            "mapping_confidence": m["confidence"], "mapping_basis": m["basis"], "severity": item["severity"]}
    for variant, prompt in ps.items():
        if tokens(SYSTEM, prompt, answer) > MAX_TOKENS:
            report[f"dropped: {variant} pair over {MAX_TOKENS} tokens"] += 1
            continue
        pairs.append({"messages": [{"role": "system", "content": SYSTEM},
                                   {"role": "user", "content": prompt},
                                   {"role": "assistant", "content": answer}],
                      "meta": {**meta, "variant": variant}})

    policy = item["files"][0][2]
    tests_prompt = pick([
        "Output type: rego tests.\nWrite the tests for this {kind}. {what}\n\n```rego\n{code}\n```",
        "Output type: rego tests.\nHere is a {kind} for {res}. Add tests that prove it flags a bad "
        "configuration and passes a good one. {what}\n\n```rego\n{code}\n```",
    ], item["path"] + "t").format(kind=item["kind"], res=item["resource"], code=policy.rstrip(),
                                  what=("Use opa test rules (test_ prefix)." if item["source"] != "kics" else
                                        "Give positive.tf and negative.tf and the expected results."))
    test_files = [f for f in files if f[1] != item["files"][0][1]]
    tests_answer = "\n\n".join(fence(lang, name, body) for lang, name, body in test_files)
    if tokens(SYSTEM, tests_prompt, tests_answer) > MAX_TOKENS:
        report["dropped: tests pair over 4096 tokens"] += 1
    else:
        pairs.append({"messages": [{"role": "system", "content": SYSTEM},
                                   {"role": "user", "content": tests_prompt},
                                   {"role": "assistant", "content": tests_answer}],
                      "meta": {**meta, "variant": "tests"}})

    map_prompt = pick([
        "Output type: control mapping.\nWhich NIST 800-53 Rev 5 controls does this {kind} give evidence "
        "for? One line per control with a short reason.\n\n```rego\n{code}\n```",
        "Output type: control mapping.\nMap this {kind} to NIST 800-53 Rev 5 controls."
        "\n\n```rego\n{code}\n```",
    ], item["path"] + "m").format(kind=item["kind"], code=policy.rstrip())
    map_answer = mapping_block(m, catalog)
    if tokens(SYSTEM, map_prompt, map_answer) > MAX_TOKENS:
        report["dropped: mapping pair over token limit"] += 1
    else:
        pairs.append({"messages": [{"role": "system", "content": SYSTEM},
                                   {"role": "user", "content": map_prompt},
                                   {"role": "assistant", "content": map_answer}],
                      "meta": {**meta, "variant": "mapping"}})
    return pairs


def split(pairs: list[dict]) -> tuple[list[dict], list[dict], list[str]]:
    by_service: dict[str, int] = Counter(p["meta"]["service"] for p in pairs)
    services = sorted(by_service)
    random.Random(SEED).shuffle(services)
    held, total = [], 0
    for s in services:
        if total >= TEST_TARGET[0]:
            break
        if total + by_service[s] <= TEST_TARGET[1]:
            held.append(s)
            total += by_service[s]
    test = [p for p in pairs if p["meta"]["service"] in held]
    train = [p for p in pairs if p["meta"]["service"] not in held]
    return train, test, sorted(held)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trivy-opa", required=True, help="OPA built from train/tools/trivy-opa")
    ap.add_argument("--docker", default="docker", help='docker command, for example "sudo docker"')
    args = ap.parse_args()
    verify = json.loads((OUT / "verify.json").read_text())
    catalog = load_catalog()
    valid = {k: v["withdrawn"] for k, v in catalog.items()}
    report: Counter = Counter()
    items = trivy_items(verify) + kics_items(verify)

    pairs, review = [], []
    for item in items:
        text = " ".join([item["title"], item["description"], item["action"]])
        m = map_controls(text, item["category"], valid)
        if not m["controls"]:
            report["dropped: no valid control mapping"] += 1
            continue
        report[f"mapping confidence {m['confidence']}"] += 1
        pairs += build_pairs(item, m, catalog, report)
        review.append({"source": item["source"], "source_id": item["source_id"], "title": item["title"],
                       "service": item["service"], "resource": item["resource"],
                       "controls": " ".join(m["controls"]), "confidence": m["confidence"],
                       "basis": m["basis"],
                       "reasons": "; ".join(f"{k}: {v}" for k, v in m["reasons"].items()),
                       "ok (yes/no)": "", "fix": ""})

    # Gate: run every answer exactly as written and keep only the ones that pass.
    results = run_tests(pairs, args.trivy_opa, shlex.split(args.docker), "own", 6)
    kept = []
    for pair, res in zip(pairs, results, strict=True):
        if res.get("pass") is False:
            report[f"dropped: {pair['meta']['variant']} answer failed its own tests: {res['why']}"] += 1
        else:
            kept.append(pair)
    report["answers run before keeping"] = sum("pass" in r for r in results)
    pairs = kept

    train, test, held = split(pairs)
    OUT.mkdir(parents=True, exist_ok=True)
    for name, rows in (("train", train), ("test", test)):
        with open(OUT / f"{name}.jsonl", "w") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
    review.sort(key=lambda r: (r["confidence"] != "low", r["source"], r["title"]))
    with open(OUT / "mapping_review.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(review[0]))
        w.writeheader()
        w.writerows(review)

    per_variant = defaultdict(Counter)
    for name, rows in (("train", train), ("test", test)):
        for r in rows:
            per_variant[name][r["meta"]["variant"]] += 1
    controls = Counter(c for r in review for c in r["controls"].split())
    summary = {
        "verified_sources": {"trivy": verify["summary"]["trivy"], "kics": verify["summary"]["kics"]},
        "checks_used": len(review),
        "pairs": {"total": len(pairs), "train": len(train), "test": len(test)},
        "pairs_by_variant": {k: dict(v) for k, v in per_variant.items()},
        "held_out_services": held,
        "mapping": {"distinct_controls": len(controls), "top": controls.most_common(15)},
        "notes": dict(report),
        "seed": SEED,
    }
    (OUT / "build_report.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
