"""Rego: opa fmt, opa check --strict, opa test, then pass/fail fixtures.

Sample files: policy.rego, policy_test.rego, optional fixtures/pass/*.json and
fixtures/fail/*.json (inputs that must produce no deny, and at least one deny).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..core import Ctx, Result, require_files, run, step_cmd


def validate(d: Path, meta: dict, res: Result, ctx: Ctx) -> None:
    if not require_files(d, ["policy.rego", "policy_test.rego"], res):
        return
    opa = ctx.which("opa")
    if not opa:
        ctx.missing(res, "opa", "opa")
        return
    files = ["policy.rego", "policy_test.rego"]
    step_cmd(res, "opa fmt (formatted)", [opa, "fmt", "--fail", "--list", *files], d)
    step_cmd(res, "opa check --strict", [opa, "check", "--strict", *files], d)

    tests = re.findall(r"(?m)^test_\w+", (d / "policy_test.rego").read_text())
    if not tests:
        res.add("opa test", "fail", "policy_test.rego has no test_ rules")
    else:
        step_cmd(res, f"opa test ({len(tests)} tests)", [opa, "test", "-v", *files], d)

    pkg = re.search(r"(?m)^package\s+([\w.]+)", (d / "policy.rego").read_text())
    fixtures = sorted((d / "fixtures").glob("*/*.json")) if (d / "fixtures").exists() else []
    if not fixtures:
        res.add("fixtures", "skip", "no fixtures in this sample (eval uses hidden ones)")
        return
    if not pkg:
        res.add("fixtures", "fail", "no package line in policy.rego")
        return
    bad = []
    for fx in fixtures:
        want_deny = fx.parent.name == "fail"
        code, out = run([opa, "eval", "-f", "json", "-d", "policy.rego", "-i", str(fx),
                         f"count(data.{pkg.group(1)}.deny)"], cwd=d)
        try:
            n = json.loads(out)["result"][0]["expressions"][0]["value"]
        except (ValueError, KeyError, IndexError):
            bad.append(f"{fx.relative_to(d)}: eval error: {out[-300:]}")
            continue
        if want_deny and n == 0:
            bad.append(f"{fx.relative_to(d)}: should be denied, got no deny")
        if not want_deny and n:
            bad.append(f"{fx.relative_to(d)}: should pass, got {n} deny")
    res.add(f"fixtures ({len(fixtures)})", "fail" if bad else "pass", "\n".join(bad))
