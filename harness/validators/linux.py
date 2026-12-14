"""Linux MDM: Intune custom compliance discovery script + rules + a fix script.

Sample files:
    discovery.sh            prints one line of JSON, e.g. {"PassMaxDays": 365}
    rules.json              Intune custom compliance rules for that JSON
    fix.sh                  applies the setting (runs as root)
    fixtures/setup_fail.sh  optional; puts a clean box in the non-compliant state

Behaviour test, in throwaway containers with no network, for each distro:
    setup_fail -> discovery (as a normal user) must be NOT compliant
    fix        -> discovery must be compliant
    fix again  -> still compliant (fix is idempotent)
Intune runs Linux discovery scripts without root, so discovery runs as an
unprivileged user here too. Settings a container can't show (disk encryption,
desktop screen lock) need the VM step in the plan.
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

from ..core import Ctx, Result, require_files, run
from ..intune_rules import evaluate, load_rules, parse_discovery_output
from .shell import has_shebang, risky_patterns, shellcheck

DISTROS = {
    "ubuntu": os.environ.get("GRC_UBUNTU_IMAGE", "ubuntu:24.04"),
    "rhel": os.environ.get("GRC_RHEL_IMAGE", "rockylinux/rockylinux:9"),
}

RUNNER = r"""#!/bin/bash
set -u
cp -r /sample /work && cd /work || exit 90
id tester >/dev/null 2>&1 || useradd -m tester >/dev/null 2>&1 || exit 91
chmod -R a+rX /work
as_user() { runuser -u tester -- bash /work/discovery.sh; }
if [ -f fixtures/setup_fail.sh ]; then bash fixtures/setup_fail.sh >/out/setup.log 2>&1 || exit 92; fi
as_user >/out/before.json 2>/out/before.err
bash fix.sh >/out/fix1.log 2>&1; echo $? >/out/fix1.rc
as_user >/out/after.json 2>/out/after.err
bash fix.sh >/out/fix2.log 2>&1; echo $? >/out/fix2.rc
as_user >/out/after2.json 2>/out/after2.err
exit 0
"""


def _read(p: Path) -> str:
    return p.read_text(errors="replace") if p.exists() else ""


def run_distro(name: str, image: str, d: Path, rules: dict, res: Result, ctx: Ctx) -> None:
    out = Path(tempfile.mkdtemp(prefix=f"grc-{name}-"))
    try:
        (out / "runner.sh").write_text(RUNNER)
        os.chmod(out, 0o777)
        code, log = run([*ctx.docker, "run", "--rm", "--network", "none",
                         "-v", f"{d}:/sample:ro", "-v", f"{out}:/out", image,
                         "bash", "/out/runner.sh"], timeout=600)
        if code != 0:
            res.add(f"{name}: container run", "fail", f"exit {code}\n{log}\n{_read(out / 'setup.log')}")
            return
        problems = []
        for stage, want in (("before", False), ("after", True), ("after2", True)):
            data, err = parse_discovery_output(_read(out / f"{stage}.json"))
            if err:
                problems.append(f"{stage}: {err} {_read(out / f'{stage}.err')[-300:]}")
                continue
            ok, why = evaluate(rules, data)
            if ok != want:
                label = {"before": "before fix", "after": "after fix", "after2": "after second fix"}[stage]
                problems.append(f"{label}: expected {'compliant' if want else 'not compliant'}, "
                                f"got {data} ({'; '.join(why) or 'compliant'})")
        for n in ("fix1", "fix2"):
            rc = _read(out / f"{n}.rc").strip()
            if rc != "0":
                tail = _read(out / f"{n}.log")[-300:]
                problems.append(f"{n.replace('fix', 'fix run ')} exited {rc}: {tail}")
        res.add(f"{name} ({image}): fail -> fix -> pass, idempotent", "fail" if problems else "pass",
                "\n".join(problems))
    finally:
        shutil.rmtree(out, ignore_errors=True)


def validate(d: Path, meta: dict, res: Result, ctx: Ctx) -> None:
    if not require_files(d, ["discovery.sh", "rules.json", "fix.sh"], res):
        return
    scripts = sorted(str(p.relative_to(d)) for p in d.rglob("*.sh"))
    has_shebang(d, scripts, res)
    shellcheck(d, scripts, res, ctx)
    risky_patterns(d, scripts, res)
    rules, errs = load_rules(d / "rules.json")
    res.add("rules.json schema", "fail" if errs else "pass", "\n".join(errs))
    if errs or rules is None:
        return
    if not ctx.docker_ok():
        ctx.missing(res, "container behaviour test", "docker", "the Linux runner")
        return
    wanted = meta.get("platforms") or list(DISTROS)
    for name in wanted:
        if name in DISTROS:
            run_distro(name, DISTROS[name], d, rules, res, ctx)
