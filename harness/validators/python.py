"""Python: ruff, bandit (security scan), pytest.

Covers both Checkov custom checks and boto3 control tests. Sample files: one or
more *.py modules plus test_*.py files. boto3 tests must use moto, never a real
AWS account: the run sets fake credentials and blocks the real endpoints.
"""
from __future__ import annotations

import sys
from pathlib import Path

from ..core import Ctx, Result, run, step_cmd

FAKE_AWS = {
    "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": "us-east-1",
    "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
}


def validate(d: Path, meta: dict, res: Result, ctx: Ctx) -> None:
    py = sys.executable
    code_files = sorted(p.name for p in d.glob("*.py") if not p.name.startswith("test_"))
    tests = sorted(p.name for p in d.glob("test_*.py"))
    res.add("required files present", "pass" if code_files and tests else "fail",
            "" if code_files and tests else "need at least one module and one test_*.py")
    if not (code_files and tests):
        return
    step_cmd(res, "ruff check", [py, "-m", "ruff", "check", "--no-cache", "."], d)
    step_cmd(res, "bandit (security scan)", [py, "-m", "bandit", "-q", "-ll", *code_files], d)
    code, out = run([py, "-m", "pytest", "-q", "-p", "no:cacheprovider", *tests], cwd=d,
                    env={**FAKE_AWS, "PYTHONDONTWRITEBYTECODE": "1"})
    res.add("pytest", "pass" if code == 0 else "fail", out[-1500:])
