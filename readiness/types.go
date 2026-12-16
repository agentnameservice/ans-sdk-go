// SPDX-License-Identifier: Apache-2.0

package readiness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Exit codes defined by the ANS Readiness Check CLI contract.
const (
	ExitCodePass          = 0
	ExitCodePolicyFailure = 1
	ExitCodeInvalidInput  = 2
)

// Default policy thresholds and bounds.
const (
	DefaultMinScore    = 75
	MaxScore           = 100
	GradeAThreshold    = 90
	GradeBThreshold    = 80
	GradeCThreshold    = 70
	GradeDThreshold    = 60
	MaxLiveAgeDays     = 30
	MaxManifestBytes   = 64 * 1024
	MaxNestingDepth    = 16
	MaxCollectionItems = 64
)

// CheckStatus represents the outcome of an individual readiness check.
type CheckStatus string

const (
	StatusPass          CheckStatus = "PASS"
	StatusWarn          CheckStatus = "WARN"
	StatusFail          CheckStatus = "FAIL"
	StatusNotRun        CheckStatus = "NOT_RUN"
	StatusNotApplicable CheckStatus = "NOT_APPLICABLE"
)

// Severity represents the impact level of a check finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Applicability indicates whether a check is mandatory, optional, or unsupported.
type Applicability string

const (
	ApplicabilityMandatory   Applicability = "mandatory"
	ApplicabilityOptional    Applicability = "optional"
	ApplicabilityUnsupported Applicability = "unsupported"
)

// Profile selects the policy evaluation profile.
type Profile string

const (
	ProfilePR  Profile = "pr"
	ProfileOTE Profile = "ote"
)

// OutputFormat selects the rendered report format.
type OutputFormat string

const (
	FormatText     OutputFormat = "text"
	FormatJSON     OutputFormat = "json"
	FormatMarkdown OutputFormat = "markdown"
	FormatSARIF    OutputFormat = "sarif"
)

// ExitError carries an explicit CLI exit code alongside an error message.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit status %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

// ParseError reports a structured recipe parsing or discovery error.
type ParseError struct {
	Field       string
	Code        string
	Message     string
	Remediation string
}

func (e *ParseError) Error() string {
	var b strings.Builder
	if e.Field != "" {
		b.WriteString(e.Field)
		b.WriteString(": ")
	}
	if e.Code != "" {
		b.WriteString("[")
		b.WriteString(e.Code)
		b.WriteString("] ")
	}
	b.WriteString(e.Message)
	if e.Remediation != "" {
		b.WriteString(" (remediation: ")
		b.WriteString(e.Remediation)
		b.WriteString(")")
	}
	return b.String()
}

// Recipe is the canonical ans-readiness.v1 connector recipe contract.
type Recipe struct {
	SchemaVersion string    `json:"schema_version"`
	Project       Project   `json:"project"`
	Source        Source    `json:"source"`
	ANS           ANSConfig `json:"ans"`
	Identity      Identity  `json:"identity"`
	Endpoint      Endpoint  `json:"endpoint"`
	Tests         Tests     `json:"tests"`
	Evidence      *Evidence `json:"evidence,omitempty"`
}

// Project describes the connector project metadata.
type Project struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Homepage    string `json:"homepage,omitempty"`
	DocsURL     string `json:"docs_url,omitempty"`
	Maintainer  string `json:"maintainer,omitempty"`
}

// Source records immutable upstream source provenance.
type Source struct {
	URL  string `json:"url"`
	Ref  string `json:"ref"`
	Path string `json:"path,omitempty"`
}

// ANSConfig declares the ANS API lane, optional origins, and SDK/CLI installation.
type ANSConfig struct {
	APIProfile      string        `json:"api_profile"`
	BaseURL         string        `json:"base_url,omitempty"`
	TransparencyURL string        `json:"transparency_url,omitempty"`
	Install         InstallConfig `json:"install"`
}

// InstallConfig pins either an SDK package or the official ans-cli release.
type InstallConfig struct {
	Method  string `json:"method"`
	Package string `json:"package,omitempty"`
	Binary  string `json:"binary,omitempty"`
	Version string `json:"version"`
	DocsURL string `json:"docs_url,omitempty"`
}

// Identity declares the agent FQDN, version, and optional live agent ID.
type Identity struct {
	Host    string `json:"host"`
	Version string `json:"version"`
	AgentID string `json:"agent_id,omitempty"`
}

// Endpoint describes the remote service endpoint and declared functions.
type Endpoint struct {
	URL         string     `json:"url"`
	Protocol    string     `json:"protocol"`
	Transports  []string   `json:"transports"`
	MetadataURL string     `json:"metadata_url,omitempty"`
	Functions   []Function `json:"functions,omitempty"`
}

// Function describes one declared capability/tool exposed by the endpoint.
type Function struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ReadOnly    *bool  `json:"read_only,omitempty"`
}

// Tests declares named, allowlisted verification/connection step identifiers.
type Tests struct {
	Setup   string `json:"setup"`
	Verify  string `json:"verify"`
	Connect string `json:"connect"`
}

// Evidence declares optional network scope, allowlist, and secret env var names.
type Evidence struct {
	Network    string   `json:"network,omitempty"`
	Allowlist  []string `json:"allowlist,omitempty"`
	SecretsEnv []string `json:"secrets_env,omitempty"`
	Scope      []string `json:"scope,omitempty"`
}

// CheckResult is one structured check outcome in readiness-artifact.json.
type CheckResult struct {
	CheckID        string        `json:"check_id"`
	Category       string        `json:"category"`
	Status         CheckStatus   `json:"status"`
	Applicability  Applicability `json:"applicability"`
	Severity       Severity      `json:"severity"`
	Points         int           `json:"points"`
	MaxPoints      int           `json:"max_points"`
	HardGate       bool          `json:"hard_gate"`
	Message        string        `json:"message"`
	Remediation    string        `json:"remediation,omitempty"`
	SourceLocation string        `json:"source_location,omitempty"`
	EvidenceRef    string        `json:"evidence_ref,omitempty"`
	Version        string        `json:"version"`
	Timestamp      string        `json:"timestamp"`
}

// PolicySummary captures the readiness score, grade, and gate decisions.
type PolicySummary struct {
	Score            int            `json:"score"`
	Grade            string         `json:"grade"`
	EarnedPoints     int            `json:"earned_points"`
	ApplicablePoints int            `json:"applicable_points"`
	MinScore         int            `json:"min_score"`
	FailOnSeverity   Severity       `json:"fail_on_severity"`
	PolicyPass       bool           `json:"policy_pass"`
	ReadinessPass    bool           `json:"readiness_pass"`
	HardGatesFailed  []string       `json:"hard_gates_failed"`
	SeverityCounts   map[string]int `json:"severity_counts"`
	SkippedRequired  int            `json:"skipped_required"`
	SkippedOptional  int            `json:"skipped_optional"`
}

// EvidenceScope keeps recipe validation, client connection, and live identity
// evidence explicitly separated, and distinguishes declared vs. exercised
// network scope.
type EvidenceScope struct {
	RecipeTested         bool     `json:"recipe_tested"`
	ClientTested         bool     `json:"client_tested"`
	LiveIdentityVerified bool     `json:"live_identity_verified"`
	LiveEvidenceStale    bool     `json:"live_evidence_stale"`
	DeclaredNetwork      string   `json:"declared_network,omitempty"`
	ExercisedNetwork     string   `json:"exercised_network"`
	NetworkMode          string   `json:"network_mode"`
	Notes                []string `json:"notes,omitempty"`
}

// Artifact is the versioned readiness-artifact.json report contract.
type Artifact struct {
	ArtifactSchema   string        `json:"artifact_schema"`
	SchemaVersion    string        `json:"schema_version"`
	SchemaDigest     string        `json:"schema_digest"`
	ToolVersion      string        `json:"tool_version"`
	ToolCommit       string        `json:"tool_commit"`
	SDKVersion       string        `json:"sdk_version"`
	SpecRef          string        `json:"spec_ref"`
	ReferenceVersion string        `json:"reference_version"`
	Profile          Profile       `json:"profile"`
	Online           bool          `json:"online"`
	SourceURL        string        `json:"source_url,omitempty"`
	SourceRef        string        `json:"source_ref,omitempty"`
	SourcePath       string        `json:"source_path,omitempty"`
	RecipePath       string        `json:"recipe_path"`
	RecipeSHA256     string        `json:"recipe_sha256"`
	CapturedAt       string        `json:"captured_at"`
	Policy           PolicySummary `json:"policy"`
	EvidenceScope    EvidenceScope `json:"evidence_scope"`
	Checks           []CheckResult `json:"checks"`
}

// CanonicalJSON serializes a Recipe to deterministic UTF-8 JSON with 2-space
// indentation, stable field order, unescaped HTML, and a trailing LF.
func CanonicalJSON(r *Recipe) ([]byte, error) {
	if r == nil {
		return nil, errors.New("recipe is nil")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, fmt.Errorf("encode canonical json: %w", err)
	}
	return buf.Bytes(), nil
}
