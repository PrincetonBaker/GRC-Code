# METADATA
# title: S3 buckets must block all public access
# description: >-
#   Every aws_s3_bucket_public_access_block created or updated in a Terraform
#   plan must turn on all four public access block settings.
# custom:
#   controls: ["AC-3", "SC-7"]
#   input: terraform plan JSON (terraform show -json)
package grc.aws.s3.public_access_block

required_flags := [
	"block_public_acls",
	"block_public_policy",
	"ignore_public_acls",
	"restrict_public_buckets",
]

changed(rc) if {
	some action in rc.change.actions
	action in {"create", "update"}
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_public_access_block"
	changed(rc)
	some flag in required_flags
	not rc.change.after[flag] == true
	msg := sprintf("%s: %s must be true (NIST 800-53 AC-3, SC-7)", [rc.address, flag])
}
