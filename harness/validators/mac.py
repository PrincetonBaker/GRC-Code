"""Mac MDM: a configuration profile plus a Bash compliance check.

Sample files:
    profile.mobileconfig  the setting, as an Apple configuration profile (XML plist)
    check.sh              prints one line of JSON, e.g. {"ScreenSaverIdleSeconds": 900}
    rules.json            Intune-style rules the JSON must meet
    fix.sh                optional; applies the setting outside MDM

Off macOS this checks the profile's structure, lints the scripts and checks the
rules file. On a macOS runner it also runs plutil -lint and runs check.sh.
"""
from __future__ import annotations

import plistlib
import sys
import uuid
from pathlib import Path

from ..core import Ctx, Result, require_files, run, step_cmd
from ..intune_rules import evaluate, load_rules, parse_discovery_output
from .shell import has_shebang, risky_patterns, shellcheck

REQUIRED_TOP = ("PayloadContent", "PayloadDisplayName", "PayloadIdentifier", "PayloadType",
                "PayloadUUID", "PayloadVersion")
REQUIRED_PAYLOAD = ("PayloadType", "PayloadIdentifier", "PayloadUUID", "PayloadVersion")


def profile_errors(profile: dict) -> list[str]:
    errs = [f"top level missing {k}" for k in REQUIRED_TOP if k not in profile]
    if profile.get("PayloadType") != "Configuration":
        errs.append("top-level PayloadType must be 'Configuration'")
    if profile.get("PayloadVersion") != 1:
        errs.append("PayloadVersion must be 1")
    uuids = [profile.get("PayloadUUID")]
    ids = [profile.get("PayloadIdentifier")]
    content = profile.get("PayloadContent") or []
    if not isinstance(content, list) or not content:
        errs.append("PayloadContent must be a non-empty array")
        content = []
    for i, p in enumerate(content):
        errs += [f"payload {i} missing {k}" for k in REQUIRED_PAYLOAD if k not in p]
        if p.get("PayloadType") == "Configuration":
            errs.append(f"payload {i}: nested Configuration payload")
        if len(p) <= len(REQUIRED_PAYLOAD):
            errs.append(f"payload {i} ({p.get('PayloadType')}) sets no settings")
        uuids.append(p.get("PayloadUUID"))
        ids.append(p.get("PayloadIdentifier"))
    for u in uuids:
        try:
            uuid.UUID(str(u))
        except ValueError:
            errs.append(f"not a valid UUID: {u!r}")
    if len(set(uuids)) != len(uuids):
        errs.append("PayloadUUIDs are not unique")
    if len(set(ids)) != len(ids):
        errs.append("PayloadIdentifiers are not unique")
    return errs


def validate(d: Path, meta: dict, res: Result, ctx: Ctx) -> None:
    if not require_files(d, ["profile.mobileconfig", "check.sh", "rules.json"], res):
        return
    try:
        profile = plistlib.loads((d / "profile.mobileconfig").read_bytes())
        res.add("profile parses as a plist", "pass")
    except Exception as exc:  # plistlib raises several types
        res.add("profile parses as a plist", "fail", str(exc))
        return
    errs = profile_errors(profile)
    res.add("profile structure", "fail" if errs else "pass", "\n".join(errs))
    plutil = ctx.which("plutil")
    if plutil:
        step_cmd(res, "plutil -lint", [plutil, "-lint", "profile.mobileconfig"], d)
    else:
        ctx.missing(res, "plutil -lint", "plutil", "the macOS runner")

    scripts = sorted(p.name for p in d.glob("*.sh"))
    has_shebang(d, scripts, res)
    shellcheck(d, scripts, res, ctx)
    risky_patterns(d, scripts, res)

    rules, errs = load_rules(d / "rules.json")
    res.add("rules.json schema", "fail" if errs else "pass", "\n".join(errs))
    if rules and not errs:
        text = (d / "check.sh").read_text()
        missing = [r["SettingName"] for r in rules["Rules"] if r["SettingName"] not in text]
        res.add("check.sh reports every rule's setting", "fail" if missing else "pass",
                f"not in check.sh: {missing}" if missing else "")

    if sys.platform != "darwin":
        res.add("run check.sh on macOS", "fail" if ctx.strict else "skip", "runs on the macOS runner")
        return
    code, out = run(["/bin/bash", "check.sh"], cwd=d, timeout=120)
    data, err = parse_discovery_output(out) if code == 0 else (None, f"exit {code}: {out}")
    res.add("check.sh prints one line of JSON", "fail" if err else "pass", err)
    if data is not None and rules:
        ok, why = evaluate(rules, data)
        # The runner is not managed, so either answer is valid; record which.
        res.add("rules evaluate on this Mac", "pass", ("compliant" if ok else "not compliant: ")
                + "; ".join(why))
