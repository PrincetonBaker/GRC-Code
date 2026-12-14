"""Command line for the harness.

    python -m harness validate samples/rego/s3_public_access_block
    python -m harness validate-all samples/            # every sample.yaml below
    python -m harness validate-all samples/ --json results.json --strict
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import Ctx, find_samples, validate

ICON = {"pass": "PASS", "fail": "FAIL", "skip": "skip"}


def print_result(r, verbose: bool) -> None:
    print(f"{ICON[r.status]}  {r.sample}  [{r.output_type}]")
    for s in r.steps:
        if verbose or s.status != "pass":
            print(f"   {ICON[s.status]}  {s.name}")
            if s.detail and (verbose or s.status == "fail"):
                for line in s.detail.splitlines()[-12:]:
                    print(f"         {line}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m harness")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("validate", "validate-all"):
        p = sub.add_parser(name)
        p.add_argument("path", type=Path)
        p.add_argument("--strict", action="store_true", help="a missing tool fails the step")
        p.add_argument("--json", type=Path, help="write results as JSON here")
        p.add_argument("-v", "--verbose", action="store_true")
        p.add_argument("--self-test", action="store_true",
                       help="compare each result to the sample's `expect` field")
    args = ap.parse_args(argv)
    ctx = Ctx(strict=args.strict)
    dirs = [args.path] if args.cmd == "validate" else find_samples(args.path)
    results, mismatches = [], []
    for d in dirs:
        r = validate(d, ctx)
        results.append(r)
        print_result(r, args.verbose)
        if args.self_test:
            from .core import load_sample
            meta = load_sample(d.resolve())
            want = meta.get("expect", "pass")
            got = "fail" if not r.ok else "pass"
            step = meta.get("expect_failing_step")
            if got != want or (step and not any(s.status == "fail" and s.name.startswith(step)
                                                for s in r.steps)):
                mismatches.append(f"{r.sample}: expected {want}"
                                  + (f" at '{step}'" if step else "") + f", got {got}")
    counts = {k: sum(1 for r in results if r.status == k) for k in ("pass", "fail", "skip")}
    print(f"\n{len(results)} samples: {counts['pass']} pass, {counts['fail']} fail, {counts['skip']} skip")
    if args.json:
        args.json.write_text(json.dumps([r.to_dict() for r in results], indent=2) + "\n")
    if args.self_test:
        print("self-test: " + ("all samples got their expected result" if not mismatches
                               else "MISMATCH\n  " + "\n  ".join(mismatches)))
        return 1 if mismatches else 0
    return 0 if counts["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
