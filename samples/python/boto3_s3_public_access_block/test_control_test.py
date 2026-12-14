import json

import boto3
import pytest
from moto import mock_aws

import control_test

ALL_ON = {flag: True for flag in control_test.REQUIRED_FLAGS}


@pytest.fixture
def s3():
    with mock_aws():
        yield boto3.client("s3", region_name="us-east-1")


def make_bucket(s3, name, config=None):
    s3.create_bucket(Bucket=name)
    if config is not None:
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=config)


def test_all_blocked_passes(s3):
    make_bucket(s3, "good", ALL_ON)
    evidence = control_test.run(s3)
    assert evidence["result"] == "pass"
    assert evidence["control_ids"] == ["AC-3", "SC-7"]


def test_missing_block_fails(s3):
    make_bucket(s3, "good", ALL_ON)
    make_bucket(s3, "open")
    evidence = control_test.run(s3)
    assert evidence["result"] == "fail"
    bad = [b for b in evidence["buckets"] if b["status"] == "fail"]
    assert [b["bucket"] for b in bad] == ["open"]


def test_partial_block_names_the_flag(s3):
    make_bucket(s3, "half", {**ALL_ON, "RestrictPublicBuckets": False})
    (result,) = control_test.run(s3)["buckets"]
    assert result["status"] == "fail"
    assert "RestrictPublicBuckets" in result["reason"]


def test_no_buckets_passes(s3):
    assert control_test.run(s3)["result"] == "pass"


def test_main_writes_evidence(s3, tmp_path, monkeypatch):
    make_bucket(s3, "open")
    monkeypatch.setattr(control_test.boto3, "client", lambda *_a, **_k: s3)
    out = tmp_path / "evidence.json"
    assert control_test.main(["--out", str(out)]) == 1
    assert json.loads(out.read_text())["buckets"][0]["bucket"] == "open"
