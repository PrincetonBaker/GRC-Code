"""Windows MDM: Intune settings (Policy CSP OMA-URIs) + a custom compliance script.

Sample files:
    settings.json   [{"omaUri": "./Device/Vendor/MSFT/Policy/Config/<Area>/<Policy>",
                      "dataType": "Integer", "value": 900}, ...]
    discovery.ps1   prints one line of JSON, e.g. {"InactivityTimeoutSeconds": 900}
    rules.json      Intune custom compliance rules for that JSON
    *.Tests.ps1     optional Pester tests (mock the registry reads)

PowerShell runs from a local pwsh or, on Linux, the official PowerShell container
image. On Linux there is no registry, so discovery.ps1 must still print valid
JSON with every setting (null when it can't read one): that is Intune's output
contract. PSScriptAnalyzer and Pester run when installed (the Windows runner).
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from ..core import Ctx, Result, require_files, run
from ..intune_rules import evaluate, load_rules, parse_discovery_output

OMA_URI = re.compile(r"^\./(Device|User)/Vendor/MSFT/Policy/Config/[A-Za-z0-9_]+/[A-Za-z0-9_]+$")
DATA_TYPES = {"Integer", "String", "Boolean", "Base64", "DateTime", "Float", "StringXml"}
CSP_ALLOWLIST = Path(__file__).resolve().parents[2] / "data" / "reference" / "policy_csp_paths.txt"
PWSH_IMAGE = os.environ.get("GRC_PWSH_IMAGE", "mcr.microsoft.com/powershell:latest")
RISKY_PS = ("Invoke-Expression", "iex ", "DownloadString", "Invoke-WebRequest", "iwr ",
            "Start-BitsTransfer", "Set-ExecutionPolicy Unrestricted", "-EncodedCommand")


def settings_errors(settings) -> list[str]:
    if not isinstance(settings, list) or not settings:
        return ["settings.json must be a non-empty array"]
    errs = []
    for i, s in enumerate(settings):
        if not isinstance(s, dict):
            errs.append(f"[{i}] must be an object")
            continue
        uri = s.get("omaUri", "")
        if not OMA_URI.match(uri):
            errs.append(f"[{i}] omaUri is not a Policy CSP path: {uri!r}")
        if s.get("dataType") not in DATA_TYPES:
            errs.append(f"[{i}] dataType {s.get('dataType')!r} not in {sorted(DATA_TYPES)}")
        if "value" not in s:
            errs.append(f"[{i}] missing value")
        elif s.get("dataType") == "Integer" and not isinstance(s["value"], int):
            errs.append(f"[{i}] Integer setting has non-integer value {s['value']!r}")
    return errs


def pwsh_cmd(ctx: Ctx, d: Path) -> list[str] | None:
    local = ctx.which("pwsh")
    if local:
        return [local, "-NoLogo", "-NoProfile", "-NonInteractive"]
    if ctx.docker_ok():
        return [*ctx.docker, "run", "--rm", "--network", "none", "-v", f"{d}:/sample:ro",
                "-w", "/sample", PWSH_IMAGE, "pwsh", "-NoLogo", "-NoProfile", "-NonInteractive"]
    return None


def validate(d: Path, meta: dict, res: Result, ctx: Ctx) -> None:
    if not require_files(d, ["settings.json", "discovery.ps1", "rules.json"], res):
        return
    try:
        errs = settings_errors(json.loads((d / "settings.json").read_text()))
    except json.JSONDecodeError as exc:
        errs = [str(exc)]
    res.add("settings.json (OMA-URI paths and types)", "fail" if errs else "pass", "\n".join(errs))
    if not errs and CSP_ALLOWLIST.exists():
        known = set(CSP_ALLOWLIST.read_text().split())
        unknown = [s["omaUri"] for s in json.loads((d / "settings.json").read_text())
                   if s["omaUri"] not in known]
        res.add("OMA-URIs exist in Policy CSP", "fail" if unknown else "pass", "\n".join(unknown))
    elif not errs:
        res.add("OMA-URIs exist in Policy CSP", "fail" if ctx.strict else "skip",
                "data/reference/policy_csp_paths.txt not built yet (week 3)")

    rules, rerrs = load_rules(d / "rules.json")
    res.add("rules.json schema", "fail" if rerrs else "pass", "\n".join(rerrs))

    scripts = sorted(p.name for p in d.glob("*.ps1"))
    hits = [f"{s}:{n}: {line.strip()}" for s in scripts
            for n, line in enumerate((d / s).read_text().splitlines(), 1)
            if any(r.lower() in line.split("#", 1)[0].lower() for r in RISKY_PS)]
    res.add("no risky commands (downloads, Invoke-Expression)", "fail" if hits else "pass",
            "\n".join(hits))

    pwsh = pwsh_cmd(ctx, d)
    if pwsh is None:
        ctx.missing(res, "PowerShell checks", "pwsh or docker", "the Windows runner")
        return
    workdir = d if ctx.which("pwsh") else None

    parse = ("$bad = 0; Get-ChildItem -Filter *.ps1 | ForEach-Object { $t=$null; $e=$null; "
             "[void][System.Management.Automation.Language.Parser]::ParseFile("
             "$_.FullName, [ref]$t, [ref]$e); "
             "foreach ($x in $e) { \"$($_.Name):$($x.Extent.StartLineNumber): $($x.Message)\"; $bad++ } }; "
             "exit $bad")
    code, out = run([*pwsh, "-Command", parse], cwd=workdir, timeout=180)
    res.add("PowerShell parses", "pass" if code == 0 else "fail", out)
    if code != 0:
        return

    code, out = run([*pwsh, "-File", "discovery.ps1"], cwd=workdir, timeout=180)
    data, err = parse_discovery_output(out) if code == 0 else (None, f"exit {code}: {out}")
    res.add("discovery.ps1 prints one line of JSON", "fail" if err else "pass", err)
    if data is not None and rules and not rerrs:
        missing = [r["SettingName"] for r in rules["Rules"] if r["SettingName"] not in data]
        res.add("JSON reports every rule's setting", "fail" if missing else "pass",
                f"missing keys: {missing}" if missing else "")
        if os.name == "nt":
            ok, why = evaluate(rules, data)
            res.add("rules evaluate on this PC", "pass", "compliant" if ok else "; ".join(why))

    has = ("$m = Get-Module -ListAvailable {0}; if ($m) {{ exit 0 }} else {{ exit 3 }}")
    code, _ = run([*pwsh, "-Command", has.format("PSScriptAnalyzer")], cwd=workdir, timeout=120)
    if code == 0:
        lint = ("$r = Invoke-ScriptAnalyzer -Path . -Severity Warning,Error; $r | Format-Table -AutoSize "
                "| Out-String -Width 200; exit [int]($r.Count -gt 0)")
        code, out = run([*pwsh, "-Command", lint], cwd=workdir, timeout=300)
        res.add("PSScriptAnalyzer", "pass" if code == 0 else "fail", out)
    else:
        ctx.missing(res, "PSScriptAnalyzer", "PSScriptAnalyzer", "the Windows runner")

    if list(d.glob("*.Tests.ps1")):
        code, _ = run([*pwsh, "-Command", has.format("Pester")], cwd=workdir, timeout=120)
        if code == 0:
            pester = ("$c = New-PesterConfiguration; $c.Run.Path='.'; $c.Run.Exit=$true; "
                      "$c.Output.Verbosity='Detailed'; Invoke-Pester -Configuration $c")
            code, out = run([*pwsh, "-Command", pester], cwd=workdir, timeout=600)
            res.add("Pester tests", "pass" if code == 0 else "fail", out)
        else:
            ctx.missing(res, "Pester tests", "Pester 5", "the Windows runner")
