// Command s3pab prints the S3 public access evidence report as JSON.
// It uses the default AWS credential chain and only reads configuration.
// Exit code: 0 all buckets pass, 1 a bucket fails, 2 the check could not run.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/grc-coder/samples/s3pab"
)

func main() {
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "aws config:", err)
		os.Exit(2)
	}
	rep, err := s3pab.Run(ctx, s3.NewFromConfig(cfg))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		os.Exit(2)
	}
	if rep.Result != "pass" {
		os.Exit(1)
	}
}
