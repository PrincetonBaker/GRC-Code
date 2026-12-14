package s3pab

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

type fakeS3 struct {
	buckets map[string]*types.PublicAccessBlockConfiguration // nil = none configured
	listErr error
}

func (f fakeS3) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := &s3.ListBucketsOutput{}
	for name := range f.buckets {
		out.Buckets = append(out.Buckets, types.Bucket{Name: aws.String(name)})
	}
	return out, nil
}

func (f fakeS3) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	cfg := f.buckets[aws.ToString(in.Bucket)]
	if cfg == nil {
		return nil, &smithy.GenericAPIError{Code: "NoSuchPublicAccessBlockConfiguration"}
	}
	return &s3.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: cfg}, nil
}

func allOn() *types.PublicAccessBlockConfiguration {
	return &types.PublicAccessBlockConfiguration{
		BlockPublicAcls: aws.Bool(true), BlockPublicPolicy: aws.Bool(true),
		IgnorePublicAcls: aws.Bool(true), RestrictPublicBuckets: aws.Bool(true),
	}
}

func TestAllBlockedPasses(t *testing.T) {
	rep, err := Run(context.Background(), fakeS3{buckets: map[string]*types.PublicAccessBlockConfiguration{"good": allOn()}})
	if err != nil || rep.Result != "pass" {
		t.Fatalf("want pass, got %v %+v", err, rep)
	}
}

func TestMissingBlockFails(t *testing.T) {
	rep, _ := Run(context.Background(), fakeS3{buckets: map[string]*types.PublicAccessBlockConfiguration{"open": nil}})
	if rep.Result != "fail" || rep.Buckets[0].Reason != "no public access block configured" {
		t.Fatalf("want fail for missing block, got %+v", rep)
	}
}

func TestPartialBlockNamesFlags(t *testing.T) {
	cfg := allOn()
	cfg.RestrictPublicBuckets = aws.Bool(false)
	cfg.BlockPublicAcls = nil
	rep, _ := Run(context.Background(), fakeS3{buckets: map[string]*types.PublicAccessBlockConfiguration{"half": cfg}})
	want := "not enabled: BlockPublicAcls, RestrictPublicBuckets"
	if rep.Buckets[0].Reason != want {
		t.Fatalf("want %q, got %q", want, rep.Buckets[0].Reason)
	}
}

func TestListErrorIsReturned(t *testing.T) {
	if _, err := Run(context.Background(), fakeS3{listErr: errors.New("denied")}); err == nil {
		t.Fatal("want error from ListBuckets")
	}
}

func TestReportCarriesControls(t *testing.T) {
	rep, _ := Run(context.Background(), fakeS3{buckets: map[string]*types.PublicAccessBlockConfiguration{}})
	if len(rep.Controls) != 2 || rep.Controls[0] != "AC-3" || rep.Result != "pass" {
		t.Fatalf("unexpected report %+v", rep)
	}
}
