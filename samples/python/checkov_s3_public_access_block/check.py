"""Checkov custom check: S3 public access block must turn on all four settings.

Maps to NIST 800-53 Rev 5 AC-3 (access enforcement) and SC-7 (boundary protection).
Load with: checkov -d <terraform dir> --external-checks-dir <this dir>
"""
from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck

REQUIRED_FLAGS = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)


def _is_true(value) -> bool:
    # Checkov wraps HCL attribute values in single-item lists.
    if isinstance(value, list):
        value = value[0] if value else None
    return value is True or (isinstance(value, str) and value.lower() == "true")


class S3PublicAccessBlockAllOn(BaseResourceCheck):
    def __init__(self) -> None:
        super().__init__(
            name="S3 public access block turns on all four settings (NIST 800-53 AC-3, SC-7)",
            id="CKV_GRC_AWS_1",
            categories=[CheckCategories.GENERAL_SECURITY],
            supported_resources=["aws_s3_bucket_public_access_block"],
        )

    def scan_resource_conf(self, conf: dict) -> CheckResult:
        missing = [flag for flag in REQUIRED_FLAGS if not _is_true(conf.get(flag))]
        self.details = [f"{flag} must be true" for flag in missing]
        return CheckResult.FAILED if missing else CheckResult.PASSED


check = S3PublicAccessBlockAllOn()
