"""Read and evaluate Intune-style custom compliance rules.

Discovery scripts (Windows PowerShell, Linux and Mac Bash) print one line of
JSON, for example {"ScreenLockSeconds": 900}. A rules file says what each
setting must be. evaluate() applies the rules the same way Intune does, so the
harness can say compliant or not compliant without an Intune tenant.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from .core import load_schema, schema_errors

OPS = {
    "IsEquals": lambda a, b: a == b,
    "NotEquals": lambda a, b: a != b,
    "GreaterThan": lambda a, b: a > b,
    "GreaterEquals": lambda a, b: a >= b,
    "LessThan": lambda a, b: a < b,
    "LessEquals": lambda a, b: a <= b,
}


def _coerce(value, dtype: str):
    if value is None:
        return None
    if dtype == "Boolean":
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes")
    if dtype == "Int64":
        return int(value)
    if dtype == "Double":
        return float(value)
    if dtype == "Version":
        return tuple(int(x) for x in str(value).split("."))
    if dtype == "DateTime":
        return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return str(value)


def load_rules(path: Path) -> tuple[dict | None, list[str]]:
    try:
        rules = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return None, [f"{path.name}: {exc}"]
    return rules, schema_errors(load_schema("intune_rules.schema.json"), rules)


def parse_discovery_output(text: str) -> tuple[dict | None, str]:
    """Intune wants exactly one line of compact JSON on stdout."""
    lines = [ln for ln in text.strip().splitlines() if ln.strip()]
    if len(lines) != 1:
        return None, f"expected one line of JSON, got {len(lines)} lines:\n{text[-500:]}"
    try:
        data = json.loads(lines[0])
    except json.JSONDecodeError as exc:
        return None, f"not JSON: {exc}: {lines[0][:200]}"
    if not isinstance(data, dict):
        return None, "JSON output must be an object of setting name -> value"
    return data, ""


def evaluate(rules: dict, discovered: dict) -> tuple[bool, list[str]]:
    """Return (compliant, reasons for each failed rule)."""
    failures = []
    for rule in rules["Rules"]:
        name, dtype = rule["SettingName"], rule["DataType"]
        if name not in discovered:
            failures.append(f"{name}: not reported by the discovery script")
            continue
        try:
            actual = _coerce(discovered[name], dtype)
            want = _coerce(rule["Operand"], dtype)
        except (TypeError, ValueError) as exc:
            failures.append(f"{name}: can't read as {dtype}: {exc}")
            continue
        if actual is None or not OPS[rule["Operator"]](actual, want):
            failures.append(f"{name}: got {discovered[name]!r}, needs {rule['Operator']} {rule['Operand']!r}")
    return not failures, failures
