package grc.aws.s3.public_access_block

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_public_access_block"
	false
	msg := "never fires"
}
