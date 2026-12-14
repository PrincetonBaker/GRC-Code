package grc.aws.s3.public_access_block_test

import data.grc.aws.s3.public_access_block as policy

pab(actions, after) := {"resource_changes": [{
	"address": "aws_s3_bucket_public_access_block.logs",
	"type": "aws_s3_bucket_public_access_block",
	"change": {"actions": actions, "after": after},
}]}

all_on := {
	"block_public_acls": true,
	"block_public_policy": true,
	"ignore_public_acls": true,
	"restrict_public_buckets": true,
}

test_all_flags_on_passes if {
	count(policy.deny) == 0 with input as pab(["create"], all_on)
}

test_one_flag_off_is_denied if {
	after := object.union(all_on, {"restrict_public_buckets": false})
	count(policy.deny) == 1 with input as pab(["update"], after)
}

test_missing_flag_is_denied if {
	after := object.remove(all_on, ["ignore_public_acls"])
	count(policy.deny) == 1 with input as pab(["create"], after)
}

test_all_flags_off_gives_four_denies if {
	off := {k: false | some k, _ in all_on}
	count(policy.deny) == 4 with input as pab(["create"], off)
}

test_delete_is_ignored if {
	count(policy.deny) == 0 with input as pab(["delete"], null)
}

test_message_names_resource_and_controls if {
	after := object.union(all_on, {"block_public_policy": false})
	msgs := policy.deny with input as pab(["create"], after)
	some m in msgs
	contains(m, "aws_s3_bucket_public_access_block.logs")
	contains(m, "AC-3")
}
