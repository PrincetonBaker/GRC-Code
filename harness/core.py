"""Shared pieces of the GRC-Coder validation harness.

A *sample* is one model output on disk: a directory holding sample.yaml plus the
files for its output type. Every training pair, eval answer and golden example
goes through the same validate() call, so "the model's score" and "is this pair
good enough to train on" are the same question.

Each step returns pass, fail or skip. A step is skipped only when its tool is
missing on this machine (for example plutil off macOS); --strict turns those
skips into failures, which is what CI uses on the runner that has the tool.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = Path(__file__).parent / "schemas"
OSCAL_INVENTORY = ROOT / "data" / "interim" / "oscal_80053_controls.jsonl"
OSCAL_REFERENCE = ROOT / "data" / "reference" / "nist_800_53_r5_ids.json"

OUTPUT_TYPES = ("rego", "python", "go", "mac", "windows", "linux")


@dataclass
class Step:
    name: str
    status: str  # "pass" | "fail" | "skip"
    detail: str = ""


@dataclass
class Result:
    sample: str
    output_type: str
    steps: list[Step] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(s.status != "fail" for s in self.steps)

    @property
    def status(self) -> str:
        if not self.ok:
            return "fail"
        return "pass" if any(s.status == "pass" for s in self.steps) else "skip"

    def add(self, name: str, status: str, detail: str = "") -> Step:
        step = Step(name, status, detail.strip()[-4000:])
        self.steps.append(step)
        return step

    def to_dict(self) -> dict:
        return {"sample": self.sample, "output_type": self.output_type,
                "status": self.status, "steps": [asdict(s) for s in self.steps]}


class Ctx:
    """Per-run settings passed to every validator."""

    def __init__(self, strict: bool = False, docker: str | None = None):
        self.strict = strict
        self.docker = shlex.split(docker or os.environ.get("GRC_DOCKER", "docker"))

    def which(self, tool: str) -> str | None:
        return shutil.which(tool)

    def missing(self, res: Result, step: str, tool: str, where: str = "") -> None:
        msg = f"{tool} not installed" + (f"; runs on {where}" if where else "")
        res.add(step, "fail" if self.strict else "skip", msg)

    def docker_ok(self) -> bool:
        try:
            return subprocess.run([*self.docker, "info"], capture_output=True,
                                  timeout=20).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 300,
        env: dict | None = None, stdin: str | None = None) -> tuple[int, str]:
    """Run a command, return (exit code, combined output). Never raises on failure."""
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, **(env or {})}, input=stdin)
        return p.returncode, (p.stdout + p.stderr)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s: {' '.join(cmd)}"
    except OSError as exc:
        return 127, str(exc)


def step_cmd(res: Result, name: str, cmd: list[str], cwd: Path, **kw) -> bool:
    code, out = run(cmd, cwd=cwd, **kw)
    res.add(name, "pass" if code == 0 else "fail", out if code else out[-600:])
    return code == 0


def load_schema(name: str) -> Draft202012Validator:
    return Draft202012Validator(json.loads((SCHEMAS / name).read_text()))


def schema_errors(validator: Draft202012Validator, data) -> list[str]:
    return [f"{'/'.join(map(str, e.path)) or '<root>'}: {e.message}"
            for e in validator.iter_errors(data)]


# ------------------------------------------------------------------ common checks
_known_controls: dict[str, bool] | None = None


def known_controls() -> dict[str, bool]:
    """800-53 Rev 5 control ID -> withdrawn flag, from the OSCAL inventory."""
    global _known_controls
    if _known_controls is None:
        _known_controls = {}
        if OSCAL_INVENTORY.exists():
            for line in OSCAL_INVENTORY.open():
                row = json.loads(line)
                _known_controls[row["id"]] = row["withdrawn"]
        elif OSCAL_REFERENCE.exists():
            _known_controls = json.loads(OSCAL_REFERENCE.read_text())
    return _known_controls


SECRET_PATTERNS = {
    "AWS access key": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Azure tenant or client secret": re.compile(
        r"(?i)(client_secret|tenant_id|tenantid)\s*[:=]\s*['\"][0-9a-f-]{20,}['\"]"),
    "Slack token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
}
ALLOWED_TEST_KEYS = {"AKIAIOSFODNN7EXAMPLE"}  # AWS's documented example key


def check_common(sample_dir: Path, meta: dict, res: Result) -> None:
    errs = schema_errors(load_schema("sample.schema.json"), meta)
    res.add("sample.yaml schema", "fail" if errs else "pass", "\n".join(errs))

    known = known_controls()
    controls = meta.get("controls") or []
    if not known:
        res.add("control IDs exist in 800-53 Rev 5", "fail" if not controls else "skip",
                "run scripts/pull_sources.py and scripts/build_inventory.py first")
    else:
        bad = [c for c in controls if c not in known]
        gone = [c for c in controls if known.get(c)]
        detail = "; ".join(filter(None, [bad and f"unknown: {bad}", gone and f"withdrawn: {gone}"]))
        res.add("control IDs exist in 800-53 Rev 5", "fail" if (bad or gone) else "pass", detail)

    hits = []
    for f in sample_dir.rglob("*"):
        if not f.is_file() or f.stat().st_size > 2_000_000:
            continue
        text = f.read_text(errors="ignore")
        for label, pat in SECRET_PATTERNS.items():
            for m in pat.finditer(text):
                if m.group(0) not in ALLOWED_TEST_KEYS:
                    hits.append(f"{f.relative_to(sample_dir)}: {label}")
    res.add("no secrets in output", "fail" if hits else "pass", "\n".join(sorted(set(hits))))


def require_files(sample_dir: Path, names: list[str], res: Result) -> bool:
    missing = [n for n in names if not (sample_dir / n).exists()]
    res.add("required files present", "fail" if missing else "pass",
            f"missing: {missing}" if missing else "")
    return not missing


def load_sample(sample_dir: Path) -> dict:
    return yaml.safe_load((sample_dir / "sample.yaml").read_text()) or {}


def validate(sample_dir: Path, ctx: Ctx | None = None) -> Result:
    from .validators import VALIDATORS  # late import avoids a cycle

    ctx = ctx or Ctx()
    sample_dir = sample_dir.resolve()
    try:
        meta = load_sample(sample_dir)
    except (OSError, yaml.YAMLError) as exc:
        res = Result(str(sample_dir), "unknown")
        res.add("sample.yaml readable", "fail", str(exc))
        return res
    otype = meta.get("output_type", "unknown")
    try:
        name = str(sample_dir.relative_to(ROOT))
    except ValueError:
        name = str(sample_dir)
    res = Result(name, otype)
    check_common(sample_dir, meta, res)
    validator = VALIDATORS.get(otype)
    if validator is None:
        res.add("output type supported", "fail", f"{otype!r} not in {OUTPUT_TYPES}")
        return res
    validator(sample_dir, meta, res, ctx)
    return res


def find_samples(root: Path) -> list[Path]:
    return sorted(p.parent for p in root.rglob("sample.yaml"))
