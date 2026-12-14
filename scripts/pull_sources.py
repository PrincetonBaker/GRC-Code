#!/usr/bin/env python3
"""Pull the public GRC-Coder sources listed in data/sources.yaml.

For each source this does a shallow, sparse git clone into data/raw/<id>,
records the exact commit, copies the license file into data/licenses/, and
checks that the license text matches what sources.yaml expects. A source whose
license does not match is marked blocked and must not be used for training.

Writes data/manifest.json. Re-running updates each clone to the latest commit
on its branch unless --pin is given, which reuses the commits in the manifest.

Usage:
    python scripts/pull_sources.py              # all sources
    python scripts/pull_sources.py --only kics  # one source
    python scripts/pull_sources.py --pin        # reproduce manifest commits
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
RAW = DATA / "raw"
LICENSES = DATA / "licenses"
MANIFEST = DATA / "manifest.json"


def run(cmd: list[str], cwd: Path | None = None) -> str:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed:\n{res.stderr.strip()}")
    return res.stdout.strip()


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def clone(src: dict, dest: Path, pin: str | None) -> str:
    """Shallow sparse clone (or update) of src into dest. Returns the commit."""
    if not (dest / ".git").exists():
        if dest.exists():
            shutil.rmtree(dest)
        run(["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse",
             "--branch", src["ref"], src["repo"], str(dest)])
    run(["git", "sparse-checkout", "set", "--no-cone", "/" + src["license_file"],
         *[f"/{p}/" for p in src["paths"]]], cwd=dest)
    run(["git", "fetch", "--depth", "1", "origin", pin or src["ref"]], cwd=dest)
    run(["git", "checkout", "-q", "--detach", "FETCH_HEAD"], cwd=dest)
    return run(["git", "rev-parse", "HEAD"], cwd=dest)


def check_license(src: dict, dest: Path) -> dict:
    lic = dest / src["license_file"]
    if not lic.exists():
        return {"status": "blocked", "reason": f"{src['license_file']} not found"}
    text = lic.read_text(errors="replace")
    missing = [m for m in src.get("license_markers", []) if m.lower() not in text.lower()]
    LICENSES.mkdir(parents=True, exist_ok=True)
    copy = LICENSES / f"{src['id']}-{lic.name}"
    shutil.copyfile(lic, copy)
    if missing:
        return {"status": "blocked", "reason": f"license text lacks {missing}",
                "file": str(copy.relative_to(ROOT))}
    return {"status": "ok", "spdx": src["license"], "file": str(copy.relative_to(ROOT)),
            "sha256": sha256(lic)}


def count_files(dest: Path, paths: list[str]) -> int:
    return sum(1 for p in paths for f in (dest / p).rglob("*") if f.is_file())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only", action="append", help="source id to pull (repeatable)")
    ap.add_argument("--pin", action="store_true", help="check out the commits in data/manifest.json")
    args = ap.parse_args()

    config = yaml.safe_load((DATA / "sources.yaml").read_text())
    old = json.loads(MANIFEST.read_text()) if MANIFEST.exists() else {"sources": {}}
    manifest = {"generated": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                "sources": dict(old.get("sources", {})),
                "excluded": config.get("excluded", [])}
    RAW.mkdir(parents=True, exist_ok=True)

    failed = False
    for src in config["sources"]:
        if args.only and src["id"] not in args.only:
            continue
        dest = RAW / src["id"]
        pin = old["sources"].get(src["id"], {}).get("commit") if args.pin else None
        print(f"[{src['id']}] pulling {src['repo']} ({pin or src['ref']})", flush=True)
        try:
            commit = clone(src, dest, pin)
            lic = check_license(src, dest)
            entry = {"repo": src["repo"], "ref": src["ref"], "commit": commit,
                     "paths": src["paths"], "use": src["use"], "license": lic,
                     "files": count_files(dest, src["paths"]),
                     "pulled": manifest["generated"]}
        except Exception as exc:  # keep going so one bad source doesn't stop the rest
            entry = {"repo": src["repo"], "error": str(exc)}
            failed = True
        manifest["sources"][src["id"]] = entry
        status = entry.get("license", {}).get("status", "error")
        print(f"[{src['id']}] {status}: commit {entry.get('commit', '-')[:12]}, "
              f"{entry.get('files', 0)} files", flush=True)
        if status != "ok":
            failed = True

    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {MANIFEST.relative_to(ROOT)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
