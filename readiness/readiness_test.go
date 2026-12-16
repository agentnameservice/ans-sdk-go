// SPDX-License-Identifier: Apache-2.0

package readiness_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentnameservice/ans-sdk-go/readiness"
)

const (
	validJSONRecipe = `{
  "schema_version": "ans-readiness.v1",
  "project": {
    "name": "Acme Remote MCP",
    "description": "Remote MCP test recipe"
  },
  "source": {
    "url": "https://github.com/agentnameservice/ans-gateway-auth",
    "ref": "b734752a2aa336fd4eaf2842d7c7067c9b3d6c2a",
    "path": "examples/mcpecho"
  },
  "ans": {
    "api_profile": "v1",
    "install": {
      "method": "sdk",
      "package": "github.com/agentnameservice/ans-sdk-go",
      "version": "v0.2.0",
      "docs_url": "https://github.com/agentnameservice/ans-sdk-go/releases/tag/v0.2.0"
    }
  },
  "identity": {
    "host": "mcp.acme-agent.org",
    "version": "v1.0.0"
  },
  "endpoint": {
    "url": "https://mcp.acme-agent.org/mcp",
    "protocol": "MCP",
    "transports": ["STREAMABLE-HTTP"],
    "functions": [
      {
        "id": "echo",
        "name": "echo",
        "read_only": true
      }
    ]
  },
  "tests": {
    "setup": "local-loopback-tls-mcpecho",
    "verify": "ans-sdk-go-verify-server-tls-hook",
    "connect": "mcp-streamable-http-echo"
  },
  "evidence": {
    "network": "offline",
    "secrets_env": ["ANS_TOKEN"],
    "scope": ["recipe_tested"]
  }
}`

	validYAMLRecipe = `schema_version: ans-readiness.v1
project:
  name: Acme Remote MCP
  description: Remote MCP test recipe
source:
  url: https://github.com/agentnameservice/ans-gateway-auth
  ref: b734752a2aa336fd4eaf2842d7c7067c9b3d6c2a
  path: examples/mcpecho
ans:
  api_profile: v1
  install:
    method: sdk
    package: github.com/agentnameservice/ans-sdk-go
    version: v0.2.0
    docs_url: https://github.com/agentnameservice/ans-sdk-go/releases/tag/v0.2.0
identity:
  host: mcp.acme-agent.org
  version: v1.0.0
endpoint:
  url: https://mcp.acme-agent.org/mcp
  protocol: MCP
  transports:
    - STREAMABLE-HTTP
  functions:
    - id: echo
      name: echo
      read_only: true
tests:
  setup: local-loopback-tls-mcpecho
  verify: ans-sdk-go-verify-server-tls-hook
  connect: mcp-streamable-http-echo
evidence:
  network: offline
  secrets_env:
    - ANS_TOKEN
  scope:
    - recipe_tested
`
)

func fixedClock() time.Time {
	return time.Date(2026, time.December, 14, 12, 0, 0, 0, time.UTC)
}

func TestSchemaBytesAndDigest(t *testing.T) {
	data, err := readiness.SchemaBytes("")
	if err != nil {
		t.Fatalf("SchemaBytes default: %v", err)
	}
	if !bytes.Contains(data, []byte(`"ans-readiness.v1"`)) {
		t.Fatal("schema missing ans-readiness.v1 const")
	}

	digest, err := readiness.SchemaDigest(readiness.SchemaVersionV1)
	if err != nil {
		t.Fatalf("SchemaDigest: %v", err)
	}
	if digest != readiness.SchemaDigestV1 {
		t.Fatalf("digest = %s, want %s", digest, readiness.SchemaDigestV1)
	}

	if _, err := readiness.SchemaBytes("ans-readiness.v99"); !errors.Is(err, readiness.ErrUnsupportedSchemaVersion) {
		t.Fatalf("expected ErrUnsupportedSchemaVersion, got: %v", err)
	}
}

func TestJSONYAMLParityAndCanonicalization(t *testing.T) {
	recJ, _, err := readiness.ParseBytes([]byte(validJSONRecipe), "json")
	if err != nil {
		t.Fatalf("parse json: %v", err)
	}
	recY, _, err := readiness.ParseBytes([]byte(validYAMLRecipe), "yaml")
	if err != nil {
		t.Fatalf("parse yaml: %v", err)
	}

	bJ, err := readiness.CanonicalJSON(recJ)
	if err != nil {
		t.Fatalf("canonical json: %v", err)
	}
	bY, err := readiness.CanonicalJSON(recY)
	if err != nil {
		t.Fatalf("canonical yaml: %v", err)
	}
	if !bytes.Equal(bJ, bY) {
		t.Fatalf("JSON/YAML canonical mismatch:\n%s\nvs\n%s", bJ, bY)
	}
	if _, err := readiness.CanonicalJSON(nil); err == nil {
		t.Fatal("expected error for nil recipe")
	}
}

func TestDiscoverManifest(t *testing.T) {
	dir := t.TempDir()
	if _, err := readiness.DiscoverManifest(dir, ""); err == nil || !strings.Contains(err.Error(), "manifest_not_found") {
		t.Fatalf("expected manifest_not_found, got: %v", err)
	}

	jsonPath := filepath.Join(dir, "ans.json")
	if err := os.WriteFile(jsonPath, []byte(validJSONRecipe), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readiness.DiscoverManifest(dir, "auto")
	if err != nil || filepath.Base(got) != "ans.json" {
		t.Fatalf("discover json: got=%q err=%v", got, err)
	}

	yamlPath := filepath.Join(dir, "ans.yaml")
	if err := os.WriteFile(yamlPath, []byte(validYAMLRecipe), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ambErr := readiness.DiscoverManifest(dir, ""); ambErr == nil || !strings.Contains(ambErr.Error(), "ambiguous_manifest") {
		t.Fatalf("expected ambiguous_manifest, got: %v", ambErr)
	}
	got, err = readiness.DiscoverManifest(dir, "ans.yaml")
	if err != nil || filepath.Base(got) != "ans.yaml" {
		t.Fatalf("explicit disambiguation failed: got=%q err=%v", got, err)
	}
}

func TestStrictParsingRejectsUnsafeInputs(t *testing.T) {
	cases := []struct {
		name     string
		format   string
		input    string
		wantCode string
	}{
		{"empty", "json", "", "empty_manifest"},
		{"unsupported_format", "toml", "a = 1", "unsupported_format"},
		{"non_object_root", "json", `[1,2,3]`, "invalid_root"},
		{"trailing_json", "json", `{}{}`, "trailing_data"},
		{"duplicate_json_key", "json", `{"schema_version":"ans-readiness.v1","schema_version":"ans-readiness.v1"}`, "duplicate_key"},
		{"unknown_field", "json", `{"schema_version":"ans-readiness.v1","extra":1}`, "decode_error"},
		{"deep_json", "json", strings.Repeat(`{"a":`, 20) + "1" + strings.Repeat("}", 20), "depth_exceeded"},
		{"duplicate_yaml_key", "yaml", "a: 1\na: 2\n", "duplicate_key"},
		{"yaml_anchor", "yaml", "a: &x hello\nb: *x\n", "unsafe_yaml_anchor"},
		{"yaml_merge", "yaml", "<<: {a: 1}\n", "unsafe_yaml_key"},
		{"yaml_multi_doc", "yaml", "a: 1\n---\nb: 2\n", "multi_document_yaml"},
		{"yaml_custom_tag", "yaml", "a: !custom val\n", "unsafe_yaml_tag"},
		{"oversized", "json", `{"a":"` + strings.Repeat("x", readiness.MaxManifestBytes+5) + `"}`, "size_exceeded"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readiness.ParseBytes([]byte(tc.input), tc.format)
			if err == nil || !strings.Contains(err.Error(), tc.wantCode) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantCode, err)
			}
		})
	}
}

func TestEvaluatePassingAndFormats(t *testing.T) {
	dir := t.TempDir()
	recipePath := filepath.Join(dir, "ans.json")
	if err := os.WriteFile(recipePath, []byte(validJSONRecipe), 0o600); err != nil {
		t.Fatal(err)
	}

	art, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{
		WorkDir:     dir,
		RecipePath:  "auto",
		Profile:     readiness.ProfilePR,
		ToolVersion: "v0.3.0-dev",
		ToolCommit:  "abc1234",
		SDKVersion:  "v0.2.0",
		Now:         fixedClock,
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !art.Policy.PolicyPass || !art.Policy.ReadinessPass {
		t.Fatalf("expected passing policy & readiness, got: %+v", art.Policy)
	}
	if art.Policy.Score != 100 || art.Policy.Grade != "A" {
		t.Fatalf("expected 100/A, got %d/%s", art.Policy.Score, art.Policy.Grade)
	}
	if !art.EvidenceScope.RecipeTested || art.EvidenceScope.ClientTested || art.EvidenceScope.LiveIdentityVerified {
		t.Fatalf("unexpected evidence scope: %+v", art.EvidenceScope)
	}
	if art.SchemaDigest != readiness.SchemaDigestV1 {
		t.Fatalf("schema digest mismatch: %s", art.SchemaDigest)
	}

	for _, format := range []readiness.OutputFormat{
		readiness.FormatText,
		readiness.FormatJSON,
		readiness.FormatMarkdown,
		readiness.FormatSARIF,
	} {
		out, err := readiness.Render(art, format)
		if err != nil {
			t.Fatalf("Render(%s): %v", format, err)
		}
		if len(out) == 0 {
			t.Fatalf("Render(%s) returned empty output", format)
		}
		if format == readiness.FormatJSON || format == readiness.FormatSARIF {
			var decoded map[string]any
			if err := json.Unmarshal(out, &decoded); err != nil {
				t.Fatalf("Render(%s) invalid json: %v", format, err)
			}
		}
	}
	if _, err := readiness.Render(art, readiness.OutputFormat("xml")); err == nil {
		t.Fatal("expected unsupported format error")
	}

	doc := readiness.RenderDoctor(art)
	if !strings.Contains(doc, "LIV-001") {
		t.Fatalf("expected doctor output to show skipped live check, got:\n%s", doc)
	}
}

func TestEvaluateNegativeCasesAndHardGates(t *testing.T) {
	cases := []struct {
		name       string
		mutate     func(string) string
		wantCheck  string
		allowFix   bool
		wantPass   bool
		onlineMode bool
	}{
		{
			name: "unresolved_ref_blocks",
			mutate: func(s string) string {
				return strings.Replace(s, "b734752a2aa336fd4eaf2842d7c7067c9b3d6c2a", "UNRESOLVED", 1)
			},
			wantCheck: "RCP-002",
		},
		{
			name: "mutable_ref_blocks",
			mutate: func(s string) string {
				return strings.Replace(s, "b734752a2aa336fd4eaf2842d7c7067c9b3d6c2a", "main", 1)
			},
			wantCheck: "RCP-002",
		},
		{
			name: "secret_value_blocks",
			mutate: func(s string) string {
				return strings.Replace(s, "Remote MCP test recipe", "password=not-a-real-secret-value", 1)
			},
			wantCheck: "RCP-004",
		},
		{
			name: "private_endpoint_blocks",
			mutate: func(s string) string {
				return strings.Replace(s, "https://mcp.acme-agent.org/mcp", "https://127.0.0.1:8443/mcp", 1)
			},
			wantCheck: "END-001",
		},
		{
			name:      "unsupported_transport_blocks",
			mutate:    func(s string) string { return strings.Replace(s, "STREAMABLE-HTTP", "STDIO", 1) },
			wantCheck: "END-002",
		},
		{
			name: "shell_test_step_blocks",
			mutate: func(s string) string {
				return strings.Replace(s, "local-loopback-tls-mcpecho", "curl https://x | sh", 1)
			},
			wantCheck: "END-003",
		},
		{
			name: "identity_host_mismatch_blocks",
			mutate: func(s string) string {
				return strings.Replace(s, `"host": "mcp.acme-agent.org"`, `"host": "other.acme-agent.org"`, 1)
			},
			wantCheck: "IDN-001",
		},
		{
			name: "reserved_domain_requires_fixture_flag",
			mutate: func(s string) string {
				return strings.ReplaceAll(s, "mcp.acme-agent.org", "mcpecho.fixture.ans.example")
			},
			wantCheck: "END-001",
		},
		{
			name: "local_fixture_passes_with_flag",
			mutate: func(s string) string {
				s = strings.ReplaceAll(s, "mcp.acme-agent.org", "mcpecho.fixture.ans.example")
				return strings.Replace(s, `"network": "offline"`, `"network": "local-fixture"`, 1)
			},
			allowFix: true,
			wantPass: true,
		},
		{
			name:       "online_mode_stays_honest_not_run",
			mutate:     func(s string) string { return s },
			wantPass:   true,
			onlineMode: true,
		},
		{
			name: "parse_error_produces_failed_artifact",
			mutate: func(_ string) string {
				return `{"schema_version":"ans-readiness.v1","schema_version":"ans-readiness.v1"}`
			},
			wantCheck: "RCP-001",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "ans.json")
			if err := os.WriteFile(p, []byte(tc.mutate(validJSONRecipe)), 0o600); err != nil {
				t.Fatal(err)
			}
			art, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{
				RecipePath:          p,
				Profile:             readiness.ProfilePR,
				Online:              tc.onlineMode,
				AllowFixtureOrigins: tc.allowFix,
				Now:                 fixedClock,
			})
			if err != nil {
				t.Fatalf("Evaluate unexpected error: %v", err)
			}
			if art.Policy.ReadinessPass != tc.wantPass {
				t.Fatalf("ReadinessPass = %t, want %t (policy=%+v)", art.Policy.ReadinessPass, tc.wantPass, art.Policy)
			}
			if art.EvidenceScope.LiveIdentityVerified {
				t.Fatal("offline/unsupported run must never claim LiveIdentityVerified")
			}
			if tc.wantCheck != "" {
				found := false
				for _, c := range art.Checks {
					if c.CheckID == tc.wantCheck && c.Status == readiness.StatusFail {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected check %s to FAIL, got: %+v", tc.wantCheck, art.Checks)
				}
			}
		})
	}
}

func TestEvaluateInvalidOptions(t *testing.T) {
	if _, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{Profile: "bogus"}); err == nil {
		t.Fatal("expected invalid profile error")
	}
	if _, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{MinScore: 150}); err == nil {
		t.Fatal("expected invalid min-score error")
	}
	if _, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{FailOnSeverity: "bogus"}); err == nil {
		t.Fatal("expected invalid severity error")
	}
	if _, err := readiness.SchemaDigest("ans-readiness.v99"); err == nil {
		t.Fatal("expected SchemaDigest error for unknown version")
	}

	baseErr := errors.New("policy failed")
	ex := &readiness.ExitError{Code: readiness.ExitCodePolicyFailure, Err: baseErr}
	if ex.Error() != "policy failed" || !errors.Is(ex, baseErr) {
		t.Fatalf("unexpected ExitError behavior: %v", ex)
	}
	if (&readiness.ExitError{Code: readiness.ExitCodeInvalidInput}).Error() != "exit status 2" {
		t.Fatal("unexpected nil-wrapped ExitError string")
	}
}

func TestParseFileEdgeCasesAndSymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	if _, _, _, err := readiness.ParseFile(dir); err == nil {
		t.Fatal("expected directory parse error")
	}
	txt := filepath.Join(dir, "ans.txt")
	if err := os.WriteFile(txt, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readiness.ParseFile(txt); err == nil {
		t.Fatal("expected unsupported extension error")
	}
	exYAML := filepath.Join(dir, "ans.yaml.example")
	if err := os.WriteFile(exYAML, []byte(validYAMLRecipe), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readiness.ParseFile(exYAML); err != nil {
		t.Fatalf("expected .yaml.example to parse, got: %v", err)
	}

	// Symlink pointing outside dir must be rejected by DiscoverManifest.
	outside := filepath.Join(t.TempDir(), "escape.json")
	if err := os.WriteFile(outside, []byte(validJSONRecipe), 0o600); err != nil {
		t.Fatal(err)
	}
	linkDir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(linkDir, "ans.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := readiness.DiscoverManifest(linkDir, ""); err == nil || !strings.Contains(err.Error(), "path_escape") {
		t.Fatalf("expected path_escape for escaping symlink, got: %v", err)
	}
}

func TestAdditionalNegativeCheckBranchesAndSARIF(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(string) string
		wantCheck string
		online    bool
	}{
		{
			name:      "bad_schema_version",
			mutate:    func(s string) string { return strings.Replace(s, "ans-readiness.v1", "ans-readiness.v2", 1) },
			wantCheck: "RCP-001",
		},
		{
			name:      "short_project_name",
			mutate:    func(s string) string { return strings.Replace(s, "Acme Remote MCP", "A", 1) },
			wantCheck: "RCP-001",
		},
		{
			name:      "bad_api_profile",
			mutate:    func(s string) string { return strings.Replace(s, `"api_profile": "v1"`, `"api_profile": "v9"`, 1) },
			wantCheck: "RCP-001",
		},
		{
			name:      "credential_source_url",
			mutate:    func(s string) string { return strings.Replace(s, "https://github.com", "https://u:p@github.com", 1) },
			wantCheck: "RCP-002",
		},
		{
			name:      "source_path_traversal",
			mutate:    func(s string) string { return strings.Replace(s, "examples/mcpecho", "../etc/passwd", 1) },
			wantCheck: "RCP-002",
		},
		{
			name:      "bad_install_semver",
			mutate:    func(s string) string { return strings.Replace(s, `"version": "v0.2.0"`, `"version": "latest"`, 1) },
			wantCheck: "RCP-003",
		},
		{
			name: "sdk_missing_package",
			mutate: func(s string) string {
				return strings.Replace(s, `"package": "github.com/agentnameservice/ans-sdk-go",`, "", 1)
			},
			wantCheck: "RCP-003",
		},
		{
			name:      "bad_install_method",
			mutate:    func(s string) string { return strings.Replace(s, `"method": "sdk"`, `"method": "curl"`, 1) },
			wantCheck: "RCP-003",
		},
		{
			name:      "invalid_secret_env_name",
			mutate:    func(s string) string { return strings.Replace(s, `"ANS_TOKEN"`, `"bad=value"`, 1) },
			wantCheck: "RCP-004",
		},
		{
			name: "http_endpoint_scheme",
			mutate: func(s string) string {
				return strings.Replace(s, "https://mcp.acme-agent.org/mcp", "http://mcp.acme-agent.org/mcp", 1)
			},
			wantCheck: "END-001",
		},
		{
			name: "query_endpoint_url",
			mutate: func(s string) string {
				return strings.Replace(s, "https://mcp.acme-agent.org/mcp", "https://mcp.acme-agent.org/mcp?x=1", 1)
			},
			wantCheck: "END-001",
		},
		{
			name: "localhost_endpoint",
			mutate: func(s string) string {
				return strings.Replace(s, "https://mcp.acme-agent.org/mcp", "https://localhost/mcp", 1)
			},
			wantCheck: "END-001",
		},
		{
			name:      "bad_protocol",
			mutate:    func(s string) string { return strings.Replace(s, `"protocol": "MCP"`, `"protocol": "HTTP"`, 1) },
			wantCheck: "END-002",
		},
		{
			name:      "empty_transports",
			mutate:    func(s string) string { return strings.Replace(s, `["STREAMABLE-HTTP"]`, `[]`, 1) },
			wantCheck: "END-002",
		},
		{
			name:      "bad_function_id",
			mutate:    func(s string) string { return strings.Replace(s, `"id": "echo"`, `"id": "bad id!"`, 1) },
			wantCheck: "END-003",
		},
		{
			name: "bad_verify_step",
			mutate: func(s string) string {
				return strings.Replace(s, "ans-sdk-go-verify-server-tls-hook", "unknown-step", 1)
			},
			wantCheck: "END-003",
		},
		{
			name:      "bad_connect_step",
			mutate:    func(s string) string { return strings.Replace(s, "mcp-streamable-http-echo", "unknown-step", 1) },
			wantCheck: "END-003",
		},
		{
			name: "malformed_endpoint_port_no_panic",
			mutate: func(s string) string {
				return strings.Replace(s, "https://mcp.acme-agent.org/mcp", "https://mcp.acme-agent.org:badport/mcp", 1)
			},
			wantCheck: "IDN-001",
		},
		{
			name:      "bad_identity_version",
			mutate:    func(s string) string { return strings.Replace(s, `"version": "v1.0.0"`, `"version": "not-semver"`, 1) },
			wantCheck: "IDN-001",
		},
		{
			name: "uppercase_identity_host",
			mutate: func(s string) string {
				return strings.Replace(s, `"host": "mcp.acme-agent.org"`, `"host": "MCP.acme-agent.org"`, 1)
			},
			wantCheck: "IDN-001",
		},
		{
			name: "online_with_live_fields_reports_unsupported_not_pass",
			mutate: func(s string) string {
				s = strings.Replace(s, `"api_profile": "v1",`, `"api_profile": "v1", "base_url": "https://api.ote-godaddy.com", "transparency_url": "https://tlog.acme-agent.org",`, 1)
				return strings.Replace(s, `"version": "v1.0.0"`, `"version": "v1.0.0", "agent_id": "agent-123"`, 1)
			},
			online: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "ans.json")
			if err := os.WriteFile(p, []byte(tc.mutate(validJSONRecipe)), 0o600); err != nil {
				t.Fatal(err)
			}
			art, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{
				RecipePath: p,
				Profile:    readiness.ProfileOTE,
				Online:     tc.online,
				Now:        fixedClock,
			})
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			if tc.wantCheck != "" {
				sarif, err := readiness.Render(art, readiness.FormatSARIF)
				if err != nil || !strings.Contains(string(sarif), tc.wantCheck) {
					t.Fatalf("expected SARIF to contain %s, err=%v out=%s", tc.wantCheck, err, sarif)
				}
				txt, err := readiness.Render(art, readiness.FormatText)
				if err != nil || !strings.Contains(string(txt), "FAIL") {
					t.Fatalf("expected text report to contain FAIL: %s", txt)
				}
				doc := readiness.RenderDoctor(art)
				if !strings.Contains(doc, tc.wantCheck) {
					t.Fatalf("expected doctor to contain %s: %s", tc.wantCheck, doc)
				}
			}
		})
	}
}

func TestSchemaParityRegressionJSONAndYAML(t *testing.T) {
	cases := []struct {
		name       string
		mutateJSON func(string) string
		mutateYAML func(string) string
	}{
		{
			name:       "identity_version_missing_v_prefix",
			mutateJSON: func(s string) string { return strings.Replace(s, `"version": "v1.0.0"`, `"version": "1.0.0"`, 1) },
			mutateYAML: func(s string) string { return strings.Replace(s, "version: v1.0.0", "version: 1.0.0", 1) },
		},
		{
			name: "duplicate_streamable_http_transport",
			mutateJSON: func(s string) string {
				return strings.Replace(s, `["STREAMABLE-HTTP"]`, `["STREAMABLE-HTTP", "STREAMABLE-HTTP"]`, 1)
			},
			mutateYAML: func(s string) string {
				return strings.Replace(s, "- STREAMABLE-HTTP", "- STREAMABLE-HTTP\n    - STREAMABLE-HTTP", 1)
			},
		},
		{
			name:       "invalid_evidence_network_online",
			mutateJSON: func(s string) string { return strings.Replace(s, `"network": "offline"`, `"network": "online"`, 1) },
			mutateYAML: func(s string) string { return strings.Replace(s, "network: offline", "network: online", 1) },
		},
		{
			name: "http_ans_base_url",
			mutateJSON: func(s string) string {
				return strings.Replace(s, `"api_profile": "v1",`, `"api_profile": "v1", "base_url": "http://api.ote-godaddy.com",`, 1)
			},
			mutateYAML: func(s string) string {
				return strings.Replace(s, "api_profile: v1", "api_profile: v1\n  base_url: http://api.ote-godaddy.com", 1)
			},
		},
		{
			name: "http_project_homepage",
			mutateJSON: func(s string) string {
				return strings.Replace(s, `"name": "Acme Remote MCP",`, `"name": "Acme Remote MCP", "homepage": "http://acme-agent.org",`, 1)
			},
			mutateYAML: func(s string) string {
				return strings.Replace(s, "name: Acme Remote MCP", "name: Acme Remote MCP\n  homepage: http://acme-agent.org", 1)
			},
		},
	}

	for _, tc := range cases {
		for _, ext := range []string{"json", "yaml"} {
			t.Run(tc.name+"_"+ext, func(t *testing.T) {
				dir := t.TempDir()
				p := filepath.Join(dir, "ans."+ext)
				content := tc.mutateJSON(validJSONRecipe)
				if ext == "yaml" {
					content = tc.mutateYAML(validYAMLRecipe)
				}
				if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				art, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{
					RecipePath: p,
					Profile:    readiness.ProfilePR,
					Now:        fixedClock,
				})
				if err != nil {
					t.Fatalf("Evaluate: %v", err)
				}
				if art.Policy.PolicyPass || art.Policy.ReadinessPass {
					t.Fatalf("expected %s (%s) to fail policy & readiness, got: %+v", tc.name, ext, art.Policy)
				}
			})
		}
	}
}

func TestDeclaredVsExercisedNetworkAndDoctorWording(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ans.json")
	content := strings.Replace(validJSONRecipe, `"network": "offline"`, `"network": "ote-readonly"`, 1)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	art, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{
		RecipePath: p,
		Profile:    readiness.ProfilePR,
		Now:        fixedClock,
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if art.EvidenceScope.DeclaredNetwork != "ote-readonly" {
		t.Fatalf("DeclaredNetwork = %q, want ote-readonly", art.EvidenceScope.DeclaredNetwork)
	}
	if art.EvidenceScope.ExercisedNetwork != "offline" || art.EvidenceScope.NetworkMode != "offline" {
		t.Fatalf("expected offline exercised network, got: %+v", art.EvidenceScope)
	}
	doc := readiness.RenderDoctor(art)
	if strings.Contains(doc, "operator credentials") || strings.Contains(doc, "--online") {
		t.Fatalf("doctor must not recommend unsupported --online/credentials: %s", doc)
	}
}

func TestScoringMinScoreAndFailOnSeverity(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ans.json")
	// Passes JSON Schema (RCP-001) but fails non-hard-gate END-003 (medium, 10 pts) -> 90/100.
	content := strings.Replace(validJSONRecipe, `"setup": "local-loopback-tls-mcpecho"`, `"setup": "custom-unlisted-step"`, 1)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default (min-score=75, fail-on-severity=critical): 90/100 passes.
	art, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{
		RecipePath: p,
		Now:        fixedClock,
	})
	if err != nil {
		t.Fatalf("Evaluate default: %v", err)
	}
	if art.Policy.Score != 90 || !art.Policy.PolicyPass || !art.Policy.ReadinessPass {
		t.Fatalf("expected 90/100 pass at default threshold, got: %+v", art.Policy)
	}

	// Raising --min-score to 95 fails readiness while policy_pass stays true.
	artHighMin, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{
		RecipePath: p,
		MinScore:   95,
		Now:        fixedClock,
	})
	if err != nil {
		t.Fatalf("Evaluate min-score=95: %v", err)
	}
	if !artHighMin.Policy.PolicyPass || artHighMin.Policy.ReadinessPass {
		t.Fatalf("expected policy_pass=true, readiness_pass=false at min-score=95, got: %+v", artHighMin.Policy)
	}

	// Lowering --fail-on-severity to medium blocks policy_pass.
	artMedGate, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{
		RecipePath:     p,
		FailOnSeverity: readiness.SeverityMedium,
		Now:            fixedClock,
	})
	if err != nil {
		t.Fatalf("Evaluate fail-on-severity=medium: %v", err)
	}
	if artMedGate.Policy.PolicyPass || artMedGate.Policy.ReadinessPass {
		t.Fatalf("expected policy_pass=false at fail-on-severity=medium, got: %+v", artMedGate.Policy)
	}
}
