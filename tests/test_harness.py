"""Tests for the harness itself: the rule engine, the structure checks, and a
self-test that every sample gets its expected result (golden pass, broken fail)."""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from harness.__main__ import main
from harness.intune_rules import evaluate, parse_discovery_output
from harness.validators.mac import profile_errors
from harness.validators.windows import settings_errors

ROOT = Path(__file__).resolve().parents[1]


def _load_build_inventory():
    spec = importlib.util.spec_from_file_location("build_inventory", ROOT / "scripts" / "build_inventory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("raw,want", [
    ("IA-5(1)(d)", "IA-5(1)"),
    ("ac-2.1", "AC-2(1)"),
    ("AC-2", "AC-2"),
    ("sc-7", "SC-7"),
])
def test_norm_control(raw, want):
    assert _load_build_inventory().norm_control(raw) == want


RULES = {"Rules": [
    {"SettingName": "PassMaxDays", "Operator": "LessEquals", "DataType": "Int64", "Operand": 365,
     "RemediationStrings": [{"Language": "en_US", "Title": "t", "Description": "d"}]},
    {"SettingName": "LockOn", "Operator": "IsEquals", "DataType": "Boolean", "Operand": True,
     "RemediationStrings": [{"Language": "en_US", "Title": "t", "Description": "d"}]},
]}


def test_rules_pass_and_fail():
    assert evaluate(RULES, {"PassMaxDays": 90, "LockOn": True})[0]
    ok, why = evaluate(RULES, {"PassMaxDays": 99999, "LockOn": True})
    assert not ok and "PassMaxDays" in why[0]


def test_rules_missing_setting_fails():
    assert not evaluate(RULES, {"PassMaxDays": 90})[0]


@pytest.mark.parametrize("text,ok", [
    ('{"PassMaxDays": 365}\n', True),
    ('{"a": 1}\n{"b": 2}\n', False),
    ("[1, 2]\n", False),
    ("not json\n", False),
])
def test_discovery_output_must_be_one_json_object(text, ok):
    data, err = parse_discovery_output(text)
    assert (data is not None) is ok, err


def test_profile_duplicate_uuid_is_caught():
    u = "6E1E2B70-6B0B-4C1F-9E7A-0F3C2D1A5B11"
    profile = {"PayloadContent": [{"PayloadType": "com.apple.screensaver", "PayloadIdentifier": "a.b",
                                   "PayloadUUID": u, "PayloadVersion": 1, "idleTime": 900}],
               "PayloadDisplayName": "x", "PayloadIdentifier": "a", "PayloadType": "Configuration",
               "PayloadUUID": u, "PayloadVersion": 1}
    assert "PayloadUUIDs are not unique" in profile_errors(profile)


def test_oma_uri_shape():
    good = [{"omaUri": "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MaxInactivityTimeDeviceLock",
             "dataType": "Integer", "value": 15}]
    bad = [{"omaUri": "./Device/Vendor/MSFT/Policy/Config/DeviceLock/Max/Inactivity",
            "dataType": "Integer", "value": "15"}]
    assert settings_errors(good) == []
    assert len(settings_errors(bad)) == 2


def _docker_ok() -> bool:
    docker = os.environ.get("GRC_DOCKER", "docker").split()
    if not shutil.which(docker[-1]) and not shutil.which(docker[0]):
        return False
    return subprocess.run([*docker, "info"], capture_output=True).returncode == 0


NEEDS = {
    "rego": lambda: bool(shutil.which("opa")),
    "python": lambda: bool(shutil.which("ruff") and shutil.which("bandit")),
    "go": lambda: bool(shutil.which("go") and shutil.which("gosec")),
    "mac": lambda: bool(shutil.which("shellcheck")),
    "windows": lambda: bool(shutil.which("pwsh")) or _docker_ok(),
    "linux": lambda: bool(shutil.which("shellcheck")) and _docker_ok(),
}


@pytest.mark.parametrize("output_type", sorted(NEEDS))
def test_samples_self_test(output_type, capsys):
    if not NEEDS[output_type]():
        pytest.skip(f"tools for {output_type} samples are not installed here")
    code = main(["validate-all", str(ROOT / "samples" / output_type), "--self-test"])
    out = capsys.readouterr().out
    assert code == 0, out
