"""Shared shell-script checks for the Mac and Linux validators."""
from __future__ import annotations

from pathlib import Path

from ..core import Ctx, Result, step_cmd

DANGEROUS = ("rm -rf /", "curl ", "wget ", "| sh", "|sh", "| bash", "|bash", "eval ", "chmod 777",
             "base64 -d", "base64 --decode")


def shellcheck(d: Path, scripts: list[str], res: Result, ctx: Ctx) -> None:
    sc = ctx.which("shellcheck")
    if not sc:
        ctx.missing(res, "shellcheck", "shellcheck")
        return
    step_cmd(res, "shellcheck", [sc, "-S", "warning", *scripts], d)


def risky_patterns(d: Path, scripts: list[str], res: Result) -> None:
    """Device scripts run as root across a fleet: flag downloads, eval and similar."""
    hits = []
    for s in scripts:
        for n, line in enumerate((d / s).read_text().splitlines(), 1):
            code = line.split("#", 1)[0]
            for pat in DANGEROUS:
                if pat in code:
                    hits.append(f"{s}:{n}: {pat.strip()!r}: {line.strip()}")
    res.add("no risky commands (downloads, eval, pipe to shell)", "fail" if hits else "pass",
            "\n".join(hits))


def has_shebang(d: Path, scripts: list[str], res: Result) -> None:
    bad = [s for s in scripts if not (d / s).read_text().startswith("#!")]
    res.add("scripts start with a shebang", "fail" if bad else "pass",
            f"missing: {bad}" if bad else "")
