// trivy-opa: OPA with Trivy's custom Rego builtins (isManaged, squealer.scan_string, ...),
// so trivy-checks' own tests run outside Trivy. Same as trivy-checks' cmd/opa.
package main

import (
	"os"

	"github.com/aquasecurity/trivy-checks/pkg/rego"
	"github.com/open-policy-agent/opa/cmd"
)

func main() {
	rego.RegisterBuiltins()
	if err := cmd.RootCommand.Execute(); err != nil {
		os.Exit(1)
	}
}
