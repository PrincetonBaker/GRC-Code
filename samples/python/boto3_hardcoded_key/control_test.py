"""Control test: every S3 bucket blocks all public access (NIST 800-53 AC-3, SC-7).

Read-only: it calls ListBuckets and GetPublicAccessBlock and changes nothing.
Run:  python control_test.py --out evidence.json
Exit code is 0 when every bucket passes, 1 when any fails.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys

import boto3
from botocore.exceptions import ClientError

CONTROLS = ["AC-3", "SC-7"]
REQUIRED_FLAGS = ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")


def check_bucket(s3, name: str) -> dict:
    try:
        cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return {"bucket": name, "status": "fail", "reason": "no public access block configured"}
        return {"bucket": name, "status": "error", "reason": err.response["Error"]["Code"]}
    off = [flag for flag in REQUIRED_FLAGS if not cfg.get(flag)]
    if off:
        return {"bucket": name, "status": "fail", "reason": f"not enabled: {', '.join(off)}"}
    return {"bucket": name, "status": "pass", "reason": "all four settings enabled"}


def run(s3) -> dict:
    buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
    results = [check_bucket(s3, b) for b in buckets]
    return {
        "control_ids": CONTROLS,
        "check": "S3 buckets block all public access",
        "collected_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "result": "pass" if all(r["status"] == "pass" for r in results) else "fail",
        "buckets": results,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="evidence.json")
    args = ap.parse_args(argv)
    evidence = run(boto3.client("s3", aws_access_key_id="AKIAZQ3DOEXAMPLEKEY9", aws_secret_access_key="not-a-real-secret"))
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=2)
    print(f"{evidence['result']}: {len(evidence['buckets'])} buckets, evidence in {args.out}")
    return 0 if evidence["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
