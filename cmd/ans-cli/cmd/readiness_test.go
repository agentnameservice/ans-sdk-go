// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/agentnameservice/ans-sdk-go/readiness"
)

const cliValidRecipe = `{
  "schema_version": "ans-readiness.v1",
  "project": { "name": "CLI Test MCP" },
  "source": {
    "url": "https://github.com/agentnameservice/ans-gateway-auth",
    "ref": "b734752a2aa336fd4eaf2842d7c7067c9b3d6c2a"
  },
  "ans": {
    "api_profile": "v1",
    "install": {
      "method": "cli",
      "binary": "ans-cli",
      "version": "v0.2.0",
      "docs_url": "https://github.com/agentnameservice/ans-sdk-go/releases/tag/v0.2.0"
    }
  },
  "identity": { "host": "cli.acme-agent.org", "version": "v1.0.0" },
  "endpoint": {
    "url": "https://cli.acme-agent.org/mcp",
    "protocol": "MCP",
    "transports": ["STREAMABLE-HTTP"]
  },
  "tests": {
    "setup": "cli-pre-registration",
    "verify": "ans-cli-verify-offline",
    "connect": "mcp-initialize-readonly"
  }
}`

func TestReadinessSchemaCommand(t *testing.T) {
	t.Cleanup(func() { viper.Reset() })

	var out bytes.Buffer
	root := buildRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"readiness", "schema", "--version", readiness.SchemaVersionV1})

	if err := root.Execute(); err != nil {
		t.Fatalf("readiness schema failed: %v", err)
	}
	if !strings.Contains(out.String(), `"ans-readiness.v1"`) {
		t.Fatalf("unexpected schema output: %s", out.String())
	}

	out.Reset()
	root = buildRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"readiness", "schema", "--digest", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatalf("readiness schema --digest --json failed: %v", err)
	}
	if !strings.Contains(out.String(), readiness.SchemaDigestV1) {
		t.Fatalf("expected digest %s in output: %s", readiness.SchemaDigestV1, out.String())
	}
}

func TestReadinessCheckAndDoctorCommands(t *testing.T) {
	t.Cleanup(func() { viper.Reset() })

	dir := t.TempDir()
	recipePath := filepath.Join(dir, "ans.json")
	if err := os.WriteFile(recipePath, []byte(cliValidRecipe), 0o600); err != nil {
		t.Fatal(err)
	}

	artifactPath := filepath.Join(dir, "out", "readiness-artifact.json")
	reportPath := filepath.Join(dir, "out", "report.md")

	var out bytes.Buffer
	root := buildRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{
		"readiness", "check",
		"--recipe", recipePath,
		"--format", "markdown",
		"--output", reportPath,
		"--artifact", artifactPath,
	})
	if err := root.Execute(); err != nil {
		t.Fatalf("readiness check failed: %v", err)
	}

	artBytes, err := os.ReadFile(artifactPath)
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	var art readiness.Artifact
	if err := json.Unmarshal(artBytes, &art); err != nil {
		t.Fatalf("unmarshal artifact: %v", err)
	}
	if !art.Policy.ReadinessPass || art.Policy.Score != 100 {
		t.Fatalf("unexpected artifact policy: %+v", art.Policy)
	}

	// Doctor on passing recipe exits 0.
	out.Reset()
	root = buildRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"readiness", "doctor", "--recipe", recipePath})
	if err := root.Execute(); err != nil {
		t.Fatalf("readiness doctor failed: %v", err)
	}
	if !strings.Contains(out.String(), "ANS Readiness Doctor") {
		t.Fatalf("unexpected doctor output: %s", out.String())
	}

	// Failing recipe must return ExitError with code 1.
	badPath := filepath.Join(dir, "bad.json")
	badRecipe := strings.Replace(cliValidRecipe, "b734752a2aa336fd4eaf2842d7c7067c9b3d6c2a", "main", 1)
	if err := os.WriteFile(badPath, []byte(badRecipe), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	root = buildRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"readiness", "check", "--recipe", badPath, "--json"})
	err = root.Execute()
	var exitErr *readiness.ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != readiness.ExitCodePolicyFailure {
		t.Fatalf("expected ExitError code 1, got: %v", err)
	}

	// Unexpected positional arguments must be rejected on check and doctor.
	for _, sub := range []string{"check", "doctor", "schema"} {
		out.Reset()
		root = buildRootCmd()
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{"readiness", sub, "unexpected.json"})
		if err := root.Execute(); err == nil {
			t.Fatalf("expected error for unexpected positional arg on readiness %s", sub)
		}
	}
}
