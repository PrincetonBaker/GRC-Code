#!/usr/bin/env python3
"""Turn the pulled sources in data/raw/ into one normalized JSONL file each.

Output (data/interim/):
    oscal_80053_controls.jsonl  one row per 800-53 Rev 5 control or enhancement
    mscp_rules.jsonl            macOS rules: check, fix, profile payload, 800-53 IDs
    cac_rules.jsonl             Linux rules: Bash fix, OVAL check, test scripts, 800-53 IDs
    trivy_checks.jsonl          AWS Rego checks with metadata
    kics_queries.jsonl          AWS Terraform Rego queries with metadata and test files
    checkov_checks.jsonl        AWS Terraform Python checks with metadata
    inventory_summary.json      counts per source, mapping coverage, unknown control IDs

These are raw materials, not training pairs. Pair building (week 3) reads them.
Only sources whose license status is "ok" in data/manifest.json are read.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data" / "interim"

CTRL_RE = re.compile(r"^([A-Za-z]{2})-(\d+)(?:\((\d+)\))?")
APPLE_MARKERS = ("Vendor Description content", "Copyright 2020 Apple")


def norm_control(raw: str) -> str | None:
    """'IA-5(1)(d)' -> 'IA-5(1)', 'ia-5.1' -> 'IA-5(1)', 'IA-5(f)' -> 'IA-5'."""
    raw = raw.strip()
    m = re.match(r"^([a-z]{2})-(\d+)(?:\.(\d+))?$", raw)  # OSCAL id form
    if m:
        fam, num, enh = m.groups()
    else:
        m = CTRL_RE.match(raw)
        if not m:
            return None
        fam, num, enh = m.groups()
    return f"{fam.upper()}-{int(num)}" + (f"({int(enh)})" if enh else "")


def licensed_ok(manifest: dict, sid: str) -> bool:
    return manifest["sources"].get(sid, {}).get("license", {}).get("status") == "ok"


def write_jsonl(name: str, rows: list[dict]) -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / name).open("w") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    return len(rows)


# ---------------------------------------------------------------- OSCAL 800-53
def _prose(parts: list[dict] | None) -> str:
    out = []
    for p in parts or []:
        label = next((x["value"] for x in p.get("props", []) if x["name"] == "label"), "")
        if p.get("prose"):
            out.append(f"{label} {p['prose']}".strip())
        out.append(_prose(p.get("parts")))
    return "\n".join(x for x in out if x)


def oscal_controls() -> list[dict]:
    base = RAW / "oscal-content/nist.gov/SP800-53/rev5/json"
    catalog = json.loads((base / "NIST_SP-800-53_rev5_catalog.json").read_text())["catalog"]
    baselines: dict[str, list[str]] = {}
    for level in ("LOW", "MODERATE", "HIGH", "PRIVACY"):
        prof = json.loads((base / f"NIST_SP-800-53_rev5_{level}-baseline_profile.json").read_text())
        for imp in prof["profile"]["imports"]:
            for inc in imp.get("include-controls", []):
                for cid in inc.get("with-ids", []):
                    baselines.setdefault(cid, []).append(level.lower())
    rows = []

    def walk(ctrl: dict, family: str) -> None:
        props = {p["name"]: p.get("value") for p in ctrl.get("props", [])}
        stmt = next((p for p in ctrl.get("parts", []) if p["name"] == "statement"), None)
        guidance = next((p for p in ctrl.get("parts", []) if p["name"] == "guidance"), None)
        rows.append({
            "id": norm_control(ctrl["id"]),
            "oscal_id": ctrl["id"],
            "label": props.get("label"),
            "family": family,
            "title": ctrl["title"],
            "withdrawn": props.get("status") == "withdrawn",
            "statement": _prose([stmt]) if stmt else "",
            "guidance": (guidance or {}).get("prose", ""),
            "params": [p["id"] for p in ctrl.get("params", [])],
            "baselines": baselines.get(ctrl["id"], []),
            "source": "oscal-content",
        })
        for sub in ctrl.get("controls", []):
            walk(sub, family)

    for group in catalog["groups"]:
        for ctrl in group.get("controls", []):
            walk(ctrl, group["title"])
    return rows


# ---------------------------------------------------------------- mSCP (macOS)
def _strip_apple(text: str | None) -> str | None:
    if text and any(m in text for m in APPLE_MARKERS):
        return None  # Apple vendor text is not CC BY 4.0; never keep it
    return text


def mscp_rules() -> list[dict]:
    rows = []
    for f in sorted((RAW / "macos-security/src/mscp/data/rules").glob("*/*.yaml")):
        d = yaml.safe_load(f.read_text())
        mac = (d.get("platforms") or {}).get("macOS") or {}
        enf = mac.get("enforcement_info")
        if not enf:  # fall back to the newest per-version block
            versions = sorted((k for k in mac if re.match(r"^\d", str(k))),
                              key=lambda v: [int(x) for x in str(v).split(".")])
            for v in reversed(versions):
                if (mac[v] or {}).get("enforcement_info"):
                    enf = mac[v]["enforcement_info"]
                    break
        enf = enf or {}
        nist = (d.get("references") or {}).get("nist") or {}
        rows.append({
            "id": d["id"],
            "section": f.parent.name,
            "title": d["title"],
            "discussion": _strip_apple(d.get("discussion")),
            "controls_80053": sorted({c for c in map(norm_control, nist.get("800-53r5") or []) if c}),
            "controls_800171": nist.get("800-171r3") or [],
            "check": (enf.get("check") or {}).get("shell"),
            "expected": (enf.get("check") or {}).get("result"),
            "fix": (enf.get("fix") or {}).get("shell"),
            "mobileconfig": d.get("mobileconfig_info"),
            "ddm": d.get("ddm_info"),
            "odv": d.get("odv"),
            "tags": d.get("tags") or [],
            "source": "macos-security",
            "path": str(f.relative_to(RAW)),
        })
    return rows


# ---------------------------------------------------------------- ComplianceAsCode (Linux)
CAC_SKIPPED: list[str] = []


def cac_rules() -> list[dict]:
    rows = []
    skipped = CAC_SKIPPED
    for f in sorted((RAW / "complianceascode/linux_os").rglob("rule.yml")):
        text = f.read_text()
        # Drop Jinja control lines ({{% if %}} etc.); CaC renders these at build time.
        clean = "\n".join(ln for ln in text.splitlines() if not ln.strip().startswith("{{%"))
        clean = re.sub(r"\{\{%.*?%\}\}", "", clean)
        clean = re.sub(r"(?m)^\{\{\{.*?\}\}\}\s*$", "", clean)  # top-level macros expand to keys
        clean = re.sub(r"\{\{\{.*?\}\}\}", "JINJA", clean)
        try:
            d = yaml.safe_load(clean) or {}
        except yaml.YAMLError:
            skipped.append(str(f.relative_to(RAW)))
            continue
        refs = d.get("references") or {}
        nist_raw = str(refs.get("nist", "") or "")
        rule_dir = f.parent
        bash = rule_dir / "bash" / "shared.sh"
        oval = rule_dir / "oval" / "shared.xml"
        tests_dir = rule_dir / "tests"
        tests = sorted(p.name for p in tests_dir.glob("*.sh")) if tests_dir.exists() else []
        rows.append({
            "id": rule_dir.name,
            "title": d.get("title"),
            "description": d.get("description"),
            "rationale": d.get("rationale"),
            "severity": d.get("severity"),
            "controls_80053": sorted({c for c in map(norm_control, nist_raw.split(",")) if c}),
            "platform": d.get("platform"),
            "template": (d.get("template") or {}).get("name"),
            "bash_fix": bash.read_text() if bash.exists() else None,
            "oval_check": oval.read_text() if oval.exists() else None,
            "tests": tests,
            "jinja": "{{{" in text or "{{%" in text,  # needs CaC's build step to render
            "source": "complianceascode",
            "path": str(f.relative_to(RAW)),
        })
    return rows


# ---------------------------------------------------------------- Trivy (Rego)
def _rego_metadata(text: str) -> dict:
    lines = []
    for line in text.splitlines():
        if not line.startswith("#"):
            break
        lines.append(line[2:] if line.startswith("# ") else line[1:])
    if lines and lines[0].strip() == "METADATA":
        try:
            return yaml.safe_load("\n".join(lines[1:])) or {}
        except yaml.YAMLError:
            return {}
    return {}


def trivy_checks() -> list[dict]:
    rows = []
    for f in sorted((RAW / "trivy-checks/checks/cloud/aws").rglob("*.rego")):
        if f.name.endswith("_test.rego"):
            continue
        text = f.read_text()
        meta = _rego_metadata(text)
        custom = meta.get("custom") or {}
        test = f.with_name(f.stem + "_test.rego")
        rows.append({
            "id": custom.get("id") or f.stem,
            "long_id": custom.get("long_id"),
            "service": custom.get("service") or f.parent.name,
            "title": meta.get("title"),
            "description": meta.get("description"),
            "severity": custom.get("severity"),
            "recommended_action": custom.get("recommended_action"),
            "frameworks": list((custom.get("frameworks") or {}).keys()),
            "rego": text,
            "rego_test": test.read_text() if test.exists() else None,
            "source": "trivy-checks",
            "path": str(f.relative_to(RAW)),
        })
    return rows


# ---------------------------------------------------------------- KICS (Rego)
def kics_queries() -> list[dict]:
    rows = []
    for q in sorted((RAW / "kics/assets/queries/terraform/aws").glob("*/query.rego")):
        meta_file = q.with_name("metadata.json")
        meta = json.loads(meta_file.read_text()) if meta_file.exists() else {}
        tdir = q.parent / "test"
        rows.append({
            "id": meta.get("id") or q.parent.name,
            "name": meta.get("queryName"),
            "description": meta.get("descriptionText"),
            "severity": meta.get("severity"),
            "category": meta.get("category"),
            "cwe": meta.get("cwe"),
            "rego": q.read_text(),
            "positive_tests": sorted(p.name for p in tdir.glob("positive*.tf")) if tdir.exists() else [],
            "negative_tests": sorted(p.name for p in tdir.glob("negative*.tf")) if tdir.exists() else [],
            "source": "kics",
            "path": str(q.relative_to(RAW)),
        })
    return rows


# ---------------------------------------------------------------- Checkov (Python)
def checkov_checks() -> list[dict]:
    rows = []
    for f in sorted((RAW / "checkov/checkov/terraform/checks/resource/aws").glob("*.py")):
        if f.name == "__init__.py":
            continue
        text = f.read_text()
        cid = re.search(r'id\s*=\s*"(CKV2?_AWS_\d+)"', text)
        name = re.search(r'name\s*=\s*"([^"]+)"', text)
        res = re.search(r"supported_resources\s*=\s*(\[[^\]]*\]|\([^)]*\))", text)
        rows.append({
            "id": cid.group(1) if cid else f.stem,
            "name": name.group(1) if name else None,
            "resources": re.findall(r"['\"](aws_[a-z0-9_]+)['\"]", res.group(1)) if res else [],
            "python": text,
            "source": "checkov",
            "path": str(f.relative_to(RAW)),
        })
    return rows


def main() -> int:
    manifest = json.loads((ROOT / "data/manifest.json").read_text())
    jobs = {
        "oscal-content": ("oscal_80053_controls.jsonl", oscal_controls),
        "macos-security": ("mscp_rules.jsonl", mscp_rules),
        "complianceascode": ("cac_rules.jsonl", cac_rules),
        "trivy-checks": ("trivy_checks.jsonl", trivy_checks),
        "kics": ("kics_queries.jsonl", kics_queries),
        "checkov": ("checkov_checks.jsonl", checkov_checks),
    }
    summary: dict = {"sources": {}}
    data: dict[str, list[dict]] = {}
    for sid, (fname, fn) in jobs.items():
        if not licensed_ok(manifest, sid):
            summary["sources"][sid] = {"skipped": "license not ok or source not pulled"}
            continue
        rows = fn()
        data[sid] = rows
        summary["sources"][sid] = {"file": f"data/interim/{fname}", "rows": write_jsonl(fname, rows)}

    # A small committed copy of the 800-53 Rev 5 IDs, so the harness can check
    # control IDs in CI without pulling the sources.
    if "oscal-content" in data:
        ref = ROOT / "data" / "reference" / "nist_800_53_r5_ids.json"
        ref.parent.mkdir(parents=True, exist_ok=True)
        ids = {r["id"]: r["withdrawn"] for r in data["oscal-content"]}
        ref.write_text(json.dumps(dict(sorted(ids.items())), indent=0) + "\n")

    # Grounding: every 800-53 ID a rule cites must exist in the OSCAL catalog.
    known = {r["id"] for r in data.get("oscal-content", [])}
    for sid in ("macos-security", "complianceascode"):
        rows = data.get(sid, [])
        mapped = [r for r in rows if r["controls_80053"]]
        unknown = sorted({c for r in rows for c in r["controls_80053"]} - known) if known else []
        summary["sources"][sid].update({
            "with_80053_mapping": len(mapped),
            "distinct_80053_ids": len({c for r in rows for c in r["controls_80053"]}),
            "unknown_80053_ids": unknown,
        })
    if "macos-security" in data:
        m = data["macos-security"]
        summary["sources"]["macos-security"].update({
            "with_check": sum(1 for r in m if r["check"]),
            "with_fix": sum(1 for r in m if r["fix"]),
            "with_profile": sum(1 for r in m if r["mobileconfig"]),
            "apple_text_dropped": sum(1 for r in m if r["discussion"] is None),
        })
    if "complianceascode" in data:
        c = data["complianceascode"]
        summary["sources"]["complianceascode"].update({
            "with_bash_fix": sum(1 for r in c if r["bash_fix"]),
            "with_template": sum(1 for r in c if r["template"]),
            "with_tests": sum(1 for r in c if r["tests"]),
            "unparsed_templated_files": len(CAC_SKIPPED),
        })
    if "oscal-content" in data:
        o = data["oscal-content"]
        summary["sources"]["oscal-content"].update({
            "active": sum(1 for r in o if not r["withdrawn"]),
            "moderate_baseline": sum(1 for r in o if "moderate" in r["baselines"]),
        })
    for sid in ("trivy-checks", "kics"):
        if sid in data:
            summary["sources"][sid]["with_tests"] = sum(
                1 for r in data[sid] if r.get("rego_test") or r.get("positive_tests"))
    summary["note"] = ("Trivy, KICS and Checkov carry no 800-53 IDs; pair building maps them "
                       "by service and control text, then a human spot-checks the mapping.")
    (OUT / "inventory_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
