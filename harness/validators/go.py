"""Go: gofmt, go vet, go build, go test, gosec (security scan).

Sample files: go.mod (and go.sum), the check package and *_test.go. Tests must
use a fake AWS client, never a real account.
"""
from __future__ import annotations

from pathlib import Path

from ..core import Ctx, Result, require_files, run, step_cmd


def validate(d: Path, meta: dict, res: Result, ctx: Ctx) -> None:
    if not require_files(d, ["go.mod"], res):
        return
    if not list(d.glob("*_test.go")):
        res.add("has go tests", "fail", "no *_test.go file")
        return
    go = ctx.which("go")
    if not go:
        ctx.missing(res, "go", "go")
        return
    env = {"GOFLAGS": "-mod=readonly", "CGO_ENABLED": "0"}
    code, out = run(["gofmt", "-l", "."], cwd=d)
    res.add("gofmt", "pass" if code == 0 and not out.strip() else "fail",
            f"not formatted: {out}" if out.strip() else "")
    step_cmd(res, "go vet", [go, "vet", "./..."], d, env=env)
    step_cmd(res, "go build", [go, "build", "./..."], d, env=env)
    step_cmd(res, "go test", [go, "test", "-count=1", "./..."], d, env=env, timeout=600)
    gosec = ctx.which("gosec")
    if gosec:
        step_cmd(res, "gosec (security scan)", [gosec, "-quiet", "-fmt", "text", "./..."], d, env=env)
    else:
        ctx.missing(res, "gosec (security scan)", "gosec")
