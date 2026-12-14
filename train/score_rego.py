"""Run the tests in Rego answers: dataset pairs or model predictions.

Each answer is split into its fenced files (policy.rego and policy_test.rego
for a Trivy check; query.rego, positive*.tf, negative*.tf and
positive_expected_result.json for a KICS query). Then:

  --tests own        run the answer's own tests (use this to check the dataset)
  --tests reference  run the model's policy against the source's own tests, which
                     the model never saw for held-out services (use this to score
                     a fine-tuned model)

Mapping answers are scored by precision and recall of 800-53 IDs against the
pair's reference mapping. Input is JSON Lines with "messages" (dataset) or
"prediction" plus "meta" (predictions from the notebook).

Usage:
  python train/score_rego.py data/pairs/rego/train.jsonl --tests own --trivy-opa PATH
  python train/score_rego.py predictions.jsonl --tests reference --trivy-opa PATH --out scores.json
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_sources as vs  # noqa: E402

ROOT = vs.ROOT
FILE_RE = re.compile(r"(?m)^([\w.-]+\.(?:rego|tf|json))\n```[a-z]*\n(.*?)\n```", re.S)
ID_RE = re.compile(r"\b([A-Z]{2}-\d{1,2}(?:\(\d{1,2}\))?)(?!\w)")


def split_files(answer: str) -> dict[str, str]:
    files = {name: body + "\n" for name, body in FILE_RE.findall(answer)}
    if not files:  # a model may drop the file names; take the first rego block as the policy
        blocks = re.findall(r"```(?:rego)?\n(.*?)\n```", answer, re.S)
        if blocks:
            files["policy.rego"] = blocks[0] + "\n"
    return files


def answer_of(row: dict) -> str:
    if "prediction" in row:
        return row["prediction"]
    return row["messages"][-1]["content"]


def score_trivy(opa: str, files: dict, meta: dict, mode: str) -> tuple[bool, str]:
    policy = files.get("policy.rego")
    if not policy:
        return False, "no policy.rego"
    if mode == "own":
        test = files.get("policy_test.rego")
        if not test:
            return False, "no policy_test.rego"
    else:
        src = ROOT / "data/raw" / meta["path"]
        test = src.with_name(src.stem + "_test.rego").read_text()
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "policy.rego").write_text(policy)
        (d / "policy_test.rego").write_text(test)
        proc = subprocess.run([opa, "test", "-f", "json", str(d / "policy.rego"), str(d / "policy_test.rego"),
                               str(vs.TRIVY / "lib")], capture_output=True, text=True, timeout=120)
        try:
            results = json.loads(proc.stdout or "[]")
        except ValueError:
            return False, "opa error: " + (proc.stderr or proc.stdout)[-200:]
        m = re.search(r"(?m)^package\s+([\w.]+)", test)
        mine = [x for x in results if m and x.get("package") == "data." + m.group(1)]
        if not mine:
            return False, "no tests ran"
        bad = [x["name"] for x in mine if x.get("fail") or x.get("error")]
        return (not bad), (f"{len(bad)} of {len(mine)} tests failed" if bad else f"{len(mine)} tests passed")


def stage_kics(files: dict, meta: dict, mode: str, q: Path) -> str | None:
    (q / "test").mkdir(parents=True)
    query = files.get("query.rego")
    if not query:
        return "no query.rego"
    (q / "query.rego").write_text(query)
    src = ROOT / "data/raw" / meta["path"]
    (q / "metadata.json").write_text((src / "metadata.json").read_text())
    if mode == "own":
        tf = {n: b for n, b in files.items() if n.endswith(".tf")}
        if not any(n.startswith("positive") for n in tf):
            return "no positive .tf"
        for n, b in tf.items():
            (q / "test" / n).write_text(b)
        exp = files.get("positive_expected_result.json")
        if exp is None:
            return "no expected results"
        (q / "test/positive_expected_result.json").write_text(exp)
    else:
        for p in (src / "test").iterdir():
            shutil.copy(p, q / "test" / p.name)
    return None


def run(rows: list[dict], opa: str, docker: list[str], mode: str, jobs: int) -> list[dict]:
    results: list[dict | None] = [None] * len(rows)
    kics_jobs = []
    tmp_root = Path(tempfile.mkdtemp())
    tmp_root.chmod(0o777)
    work = tmp_root / "queries/terraform/aws"
    work.mkdir(parents=True)

    def one(i: int) -> None:
        row = rows[i]
        meta = row["meta"]
        ans = answer_of(row)
        if meta["variant"] == "mapping" or meta["variant"] in ("control", "plain", "resource"):
            got = set(ID_RE.findall(ans.split("```")[0]))
            want = set(meta["controls"])
            tp = len(got & want)
            mapping = {"precision": tp / len(got) if got else 0.0, "recall": tp / len(want) if want else 0.0}
        else:
            mapping = None
        if meta["variant"] == "mapping":
            results[i] = {"variant": "mapping", "source": meta["source"], "mapping": mapping}
            return
        files = split_files(ans)
        if meta["variant"] == "tests":
            # the policy is in the prompt; put it with the answer's tests
            prompt = row["messages"][1]["content"] if "messages" in row else row.get("prompt", "")
            code = re.search(r"```rego\n(.*?)\n```", prompt, re.S)
            if code:
                files[("query.rego" if meta["source"] == "kics" else "policy.rego")] = code.group(1) + "\n"
        base = {"variant": meta["variant"], "source": meta["source"], "mapping": mapping}
        if meta["source"] == "trivy-checks":
            ok, why = score_trivy(opa, files, meta, "own" if meta["variant"] == "tests" else mode)
            results[i] = {**base, "pass": ok, "why": why}
        else:
            q = work / f"p{i:05d}"
            err = stage_kics(files, meta, "own" if meta["variant"] == "tests" else mode, q)
            if err:
                results[i] = {**base, "pass": False, "why": err}
            else:
                kics_jobs.append((i, q))
                results[i] = base

    with ThreadPoolExecutor(jobs) as ex:
        list(ex.map(one, range(len(rows))))

    if kics_jobs:
        # reuse the verifier: the staged folders look like KICS query folders
        lib = vs.KICS / "libraries"
        names = [q.name for _, q in kics_jobs]
        out = tmp_root / "out"
        out.mkdir()
        out.chmod(0o777)
        chunks = [names[k::jobs] for k in range(jobs)]

        def batch(chunk: list[str]) -> None:
            script = ("for q in " + " ".join(chunk) + "; do mkdir -p /out/$q; "
                      "/app/bin/kics scan -p /w/$q/test -q /w/$q --libraries-path /kicslib -o /out/$q "
                      "--output-name r --report-formats json --disable-secrets --experimental-queries "
                      "--type Terraform --no-progress --ci >/out/$q/log.txt 2>&1; done")
            subprocess.run([*docker, "run", "--rm", "--network", "none", "-v", f"{work}:/w:ro",
                            "-v", f"{lib}:/kicslib:ro", "-v", f"{out}:/out", "--entrypoint", "sh",
                            "checkmarx/kics:latest", "-c", script], capture_output=True, timeout=7200)

        with ThreadPoolExecutor(jobs) as ex:
            list(ex.map(batch, [c for c in chunks if c]))
        for i, q in kics_jobs:
            verdict = vs.check_kics(q, out)
            ok = verdict["status"] == "kept"
            results[i] = {**results[i], "pass": ok, "why": verdict.get("reason", "ok")}
    shutil.rmtree(tmp_root, ignore_errors=True)
    return results


def summarize(results: list[dict]) -> dict:
    by = defaultdict(Counter)
    maps = defaultdict(list)
    for r in results:
        key = f"{r['source']}/{r['variant']}"
        if "pass" in r:
            by[key]["pass" if r["pass"] else "fail"] += 1
        if r.get("mapping"):
            maps[r["variant"]].append(r["mapping"])
    code = {k: {**v, "pass_rate": round(v["pass"] / (v["pass"] + v["fail"]), 3)}
            for k, v in sorted(by.items())}
    mapping = {}
    for k, v in maps.items():
        p = sum(x["precision"] for x in v) / len(v)
        rc = sum(x["recall"] for x in v) / len(v)
        mapping[k] = {"precision": round(p, 3), "recall": round(rc, 3),
                      "f1": round(2 * p * rc / (p + rc), 3) if p + rc else 0.0, "n": len(v)}
    total = sum(v["pass"] + v["fail"] for v in by.values())
    passed = sum(v["pass"] for v in by.values())
    return {"code_pass_rate": round(passed / total, 3) if total else None, "code": code, "mapping": mapping}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--tests", choices=["own", "reference"], default="own")
    ap.add_argument("--trivy-opa", required=True)
    ap.add_argument("--docker", default="docker")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--out")
    args = ap.parse_args()
    rows = [json.loads(line) for line in open(args.file)]
    results = run(rows, args.trivy_opa, shlex.split(args.docker), args.tests, args.jobs)
    summary = summarize(results)
    failures = [{"line": i + 1, **r} for i, r in enumerate(results) if r.get("pass") is False]
    summary["failures"] = failures[:200]
    if args.out:
        Path(args.out).write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "failures"}, indent=1))
    print(f"{len(failures)} code answers failed")


if __name__ == "__main__":
    main()
