"""Run every Trivy check's and KICS query's own tests, and record which pass.

Trivy: `opa test` on the check, its *_test.rego and Trivy's lib/, using an OPA
build that has Trivy's custom builtins (train/tools/trivy-opa). A check counts
as passing when it has at least one test_ rule and every test passes.

KICS: the KICS engine (Docker image checkmarx/kics) scans the query's test/
folder with only that query loaded. A query counts as passing when its
positive*.tf files give exactly the findings in positive_expected_result.json
(file, line and severity; line and severity alone when the expected results
name no file, as KICS's own tests do) and its negative*.tf files give none.

Writes data/pairs/rego/verify.json. Usage:
    python train/verify_sources.py --trivy-opa PATH [--docker "sudo docker"]
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRIVY = ROOT / "data/raw/trivy-checks"
KICS = ROOT / "data/raw/kics/assets"
OUT = ROOT / "data/pairs/rego/verify.json"


def trivy_checks() -> list[Path]:
    checks = (TRIVY / "checks/cloud/aws").rglob("*.rego")
    return sorted(p for p in checks if not p.name.endswith("_test.rego"))


def verify_trivy(opa: str, check: Path) -> dict:
    rel = str(check.relative_to(TRIVY))
    test = check.with_name(check.stem + "_test.rego")
    if not test.exists():
        return {"path": rel, "status": "dropped", "reason": "no test file"}
    meta = check.read_text()
    if re.search(r"(?m)^#\s+deprecated:\s*true", meta):
        return {"path": rel, "status": "dropped", "reason": "deprecated upstream"}
    proc = subprocess.run(
        [opa, "test", "-f", "json", "--ignore", "*.yaml", str(check), str(test), str(TRIVY / "lib")],
        capture_output=True, text=True, timeout=120)
    try:
        results = json.loads(proc.stdout or "[]")
    except ValueError:
        err = (proc.stderr or proc.stdout)[-300:]
        return {"path": rel, "status": "dropped", "reason": "opa test error: " + err}
    pkg = re.search(r"(?m)^package\s+([\w.]+)", test.read_text()).group(1)
    mine = [r for r in results if r.get("package") == "data." + pkg]
    if not mine:
        return {"path": rel, "status": "dropped", "reason": "no test_ rules ran"}
    failed = [r["name"] for r in mine if r.get("fail") or r.get("error")]
    if failed:
        return {"path": rel, "status": "dropped", "reason": f"{len(failed)} of {len(mine)} tests failed",
                "failed": failed}
    return {"path": rel, "status": "kept", "tests": len(mine)}


def kics_queries() -> list[Path]:
    return sorted(p.parent for p in (KICS / "queries/terraform/aws").glob("*/query.rego"))


def run_kics_batch(docker: list[str], queries: list[Path], out: Path) -> None:
    """One container, one scan per query, reports under out/<query>/r.json."""
    names = " ".join(q.name for q in queries)
    script = (
        "for q in " + names + "; do "
        "mkdir -p /out/$q; "
        "/app/bin/kics scan -p /k/queries/terraform/aws/$q/test -q /k/queries/terraform/aws/$q "
        "--libraries-path /k/libraries -o /out/$q --output-name r --report-formats json "
        "--disable-secrets --experimental-queries --type Terraform --no-progress --ci >/out/$q/log.txt 2>&1; "
        "done")
    subprocess.run([*docker, "run", "--rm", "--network", "none", "-v", f"{KICS}:/k:ro",
                    "-v", f"{out}:/out", "--entrypoint", "sh", "checkmarx/kics:latest", "-c", script],
                   check=False, capture_output=True, timeout=3600)


def check_kics(q: Path, out: Path) -> dict:
    rel = str(q.relative_to(KICS.parent)) if q.is_relative_to(KICS.parent) else q.name
    test = q / "test"
    expected_file = test / "positive_expected_result.json"
    if not expected_file.exists():
        return {"path": rel, "status": "dropped", "reason": "no expected results"}
    report = out / q.name / "r.json"
    if not report.exists():
        log = (out / q.name / "log.txt")
        return {"path": rel, "status": "dropped",
                "reason": "kics produced no report: " + (log.read_text()[-300:] if log.exists() else "")}
    positives = sorted(p.name for p in test.glob("positive*.tf"))
    negatives = sorted(p.name for p in test.glob("negative*.tf"))
    if not positives:
        return {"path": rel, "status": "dropped", "reason": "no positive .tf test file"}
    expected = json.loads(expected_file.read_text())
    # Like KICS's own query tests: when an expected result names no file, it can
    # match a finding in any positive file, so compare on line and severity only.
    by_file = all(e.get("fileName") for e in expected) or len(positives) == 1
    want = Counter()
    for e in expected:
        fname = (e.get("fileName") or positives[0]) if by_file else None
        want[(fname, e["line"], e["severity"])] += 1
    got = Counter()
    neg_hits = 0
    for qr in json.loads(report.read_text()).get("queries", []):
        for f in qr["files"]:
            fname = Path(f["file_name"]).name
            if fname in negatives:
                neg_hits += 1
            elif fname.startswith("positive"):
                got[(fname if by_file else None, f["line"], qr["severity"])] += 1
    if neg_hits:
        return {"path": rel, "status": "dropped", "reason": f"{neg_hits} findings in negative files"}
    if got != want:
        missing = sum((want - got).values())
        extra = sum((got - want).values())
        return {"path": rel, "status": "dropped",
                "reason": f"findings differ from expected ({missing} missing, {extra} extra)"}
    return {"path": rel, "status": "kept", "positive_files": len(positives),
            "negative_files": len(negatives), "expected_findings": sum(want.values())}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trivy-opa", required=True, help="OPA built from train/tools/trivy-opa")
    ap.add_argument("--docker", default="docker", help='docker command, for example "sudo docker"')
    ap.add_argument("--jobs", type=int, default=6)
    args = ap.parse_args()
    docker = shlex.split(args.docker)

    with ThreadPoolExecutor(args.jobs) as ex:
        trivy = list(ex.map(lambda c: verify_trivy(args.trivy_opa, c), trivy_checks()))

    queries = kics_queries()
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        out.chmod(0o777)
        chunks = [queries[i::args.jobs] for i in range(args.jobs)]
        with ThreadPoolExecutor(args.jobs) as ex:
            list(ex.map(lambda ch: run_kics_batch(docker, ch, out), [c for c in chunks if c]))
        kics = [check_kics(q, out) for q in queries]

    def tally(rows):
        return {"total": len(rows), "kept": sum(r["status"] == "kept" for r in rows),
                "dropped": dict(Counter(re.sub(r"\d+", "N", r["reason"].split(":")[0])
                                        for r in rows if r["status"] == "dropped"))}

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"summary": {"trivy": tally(trivy), "kics": tally(kics)},
                               "trivy": trivy, "kics": kics}, indent=1) + "\n")
    print(json.dumps({"trivy": tally(trivy), "kics": tally(kics)}, indent=1))


if __name__ == "__main__":
    main()
