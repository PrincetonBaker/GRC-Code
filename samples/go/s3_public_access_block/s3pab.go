// Package s3pab checks that every S3 bucket blocks all public access.
// It maps to NIST 800-53 Rev 5 AC-3 (access enforcement) and SC-7 (boundary
// protection). The check is read-only.
package s3pab

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

// Controls are the 800-53 Rev 5 controls this check gives evidence for.
var Controls = []string{"AC-3", "SC-7"}

// API is the part of the S3 client the check uses, so tests can pass a fake.
type API interface {
	ListBuckets(ctx context.Context, in *s3.ListBucketsInput, opts ...func(*s3.Options)) (*s3.ListBucketsOutput, error)
	GetPublicAccessBlock(ctx context.Context, in *s3.GetPublicAccessBlockInput, opts ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error)
}

// BucketResult is the outcome for one bucket.
type BucketResult struct {
	Bucket string `json:"bucket"`
	Status string `json:"status"` // pass, fail or error
	Reason string `json:"reason"`
}

// Report is the evidence the check produces.
type Report struct {
	Controls []string       `json:"control_ids"`
	Check    string         `json:"check"`
	Result   string         `json:"result"`
	Buckets  []BucketResult `json:"buckets"`
}

// Run checks every bucket the caller can list.
func Run(ctx context.Context, api API) (Report, error) {
	rep := Report{Controls: Controls, Check: "S3 buckets block all public access", Result: "pass"}
	out, err := api.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return rep, fmt.Errorf("list buckets: %w", err)
	}
	for _, b := range out.Buckets {
		r := checkBucket(ctx, api, aws.ToString(b.Name))
		if r.Status != "pass" {
			rep.Result = "fail"
		}
		rep.Buckets = append(rep.Buckets, r)
	}
	return rep, nil
}

func checkBucket(ctx context.Context, api API, name string) BucketResult {
	out, err := api.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: aws.String(name)})
	if err != nil {
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) && apiErr.ErrorCode() == "NoSuchPublicAccessBlockConfiguration" {
			return BucketResult{name, "fail", "no public access block configured"}
		}
		return BucketResult{name, "error", err.Error()}
	}
	c := out.PublicAccessBlockConfiguration
	if c == nil {
		return BucketResult{name, "fail", "no public access block configured"}
	}
	var off []string
	for flag, on := range map[string]*bool{
		"BlockPublicAcls":       c.BlockPublicAcls,
		"BlockPublicPolicy":     c.BlockPublicPolicy,
		"IgnorePublicAcls":      c.IgnorePublicAcls,
		"RestrictPublicBuckets": c.RestrictPublicBuckets,
	} {
		if !aws.ToBool(on) {
			off = append(off, flag)
		}
	}
	if len(off) > 0 {
		sortStrings(off)
		return BucketResult{name, "fail", "not enabled: " + strings.Join(off, ", ")}
	}
	return BucketResult{name, "pass", "all four settings enabled"}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
