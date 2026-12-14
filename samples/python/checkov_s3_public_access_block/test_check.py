import pytest
from checkov.common.models.enums import CheckResult

from check import REQUIRED_FLAGS, S3PublicAccessBlockAllOn

ALL_ON = {flag: [True] for flag in REQUIRED_FLAGS}


@pytest.fixture
def check():
    return S3PublicAccessBlockAllOn()


def test_all_on_passes(check):
    assert check.scan_resource_conf(dict(ALL_ON)) == CheckResult.PASSED


@pytest.mark.parametrize("flag", REQUIRED_FLAGS)
def test_each_flag_off_fails(check, flag):
    conf = {**ALL_ON, flag: [False]}
    assert check.scan_resource_conf(conf) == CheckResult.FAILED
    assert check.details == [f"{flag} must be true"]


def test_missing_flag_fails(check):
    conf = {k: v for k, v in ALL_ON.items() if k != "block_public_policy"}
    assert check.scan_resource_conf(conf) == CheckResult.FAILED


def test_string_true_from_variables_passes(check):
    conf = {flag: ["true"] for flag in REQUIRED_FLAGS}
    assert check.scan_resource_conf(conf) == CheckResult.PASSED


def test_targets_only_the_public_access_block(check):
    assert check.supported_resources == ["aws_s3_bucket_public_access_block"]
