// SPDX-License-Identifier: Apache-2.0

package readiness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/agentnameservice/ans-sdk-go/models"
)

const (
	checkWeightStandard  = 10
	checkWeightIdentity  = 20
	totalReadinessChecks = 11
	minProjectNameLen    = 2
	maxProjectNameLen    = 120
	minHostLabels        = 2
	maxFunctionsCount    = 32

	severityRankCritical = 4
	severityRankHigh     = 3
	severityRankMedium   = 2
	severityRankLow      = 1
	severityRankInfo     = 0

	categoryRecipe   = "recipe"
	categoryEndpoint = "endpoint"
	categoryIdentity = "identity"
	categoryLive     = "live"

	networkLocalFixture = "local-fixture"
	networkOffline      = "offline"
	installMethodSDK    = "sdk"
	installMethodCLI    = "cli"
	protocolMCP         = "MCP"
	transportStreamHTTP = "STREAMABLE-HTTP"
	fieldEndpointURL    = "endpoint.url"
)

// CheckOptions configures a readiness evaluation run.
type CheckOptions struct {
	WorkDir             string
	RecipePath          string
	Profile             Profile
	Online              bool
	MinScore            int
	FailOnSeverity      Severity
	AllowFixtureOrigins bool
	ToolVersion         string
	ToolCommit          string
	SDKVersion          string
	Now                 func() time.Time
}

// Evaluate loads a recipe, runs all applicable offline checks (and marks live
// checks explicitly as NOT_RUN when offline or unsupported), applies policy
// gates and scoring, and returns a versioned Artifact.
func Evaluate(ctx context.Context, opts CheckOptions) (*Artifact, error) {
	normalized, err := normalizeOptions(opts)
	if err != nil {
		return nil, &ExitError{Code: ExitCodeInvalidInput, Err: err}
	}

	schemaDigest, err := SchemaDigest(SchemaVersionV1)
	if err != nil {
		return nil, &ExitError{Code: ExitCodeInvalidInput, Err: err}
	}

	resolvedPath, err := resolveRecipePath(normalized.WorkDir, normalized.RecipePath)
	if err != nil {
		return nil, &ExitError{Code: ExitCodeInvalidInput, Err: err}
	}

	rec, rawMap, rawBytes, parseErr := ParseFile(resolvedPath)
	nowStr := normalized.Now().UTC().Format(time.RFC3339)

	sum := sha256.Sum256(rawBytes)
	recipeSHA := hex.EncodeToString(sum[:])

	art := &Artifact{
		ArtifactSchema:   ArtifactSchemaV1,
		SchemaVersion:    SchemaVersionV1,
		SchemaDigest:     schemaDigest,
		ToolVersion:      normalized.ToolVersion,
		ToolCommit:       normalized.ToolCommit,
		SDKVersion:       normalized.SDKVersion,
		SpecRef:          SpecBaselineRef,
		ReferenceVersion: ReferenceBaselineVersion,
		Profile:          normalized.Profile,
		Online:           normalized.Online,
		RecipePath:       resolvedPath,
		RecipeSHA256:     recipeSHA,
		CapturedAt:       nowStr,
	}

	if parseErr != nil {
		art.Checks = []CheckResult{{
			CheckID:        "RCP-001",
			Category:       categoryRecipe,
			Status:         StatusFail,
			Applicability:  ApplicabilityMandatory,
			Severity:       SeverityCritical,
			Points:         0,
			MaxPoints:      checkWeightStandard,
			HardGate:       true,
			Message:        parseErr.Error(),
			Remediation:    "fix manifest syntax, duplicate keys, unknown fields, or unsafe YAML constructs",
			SourceLocation: resolvedPath,
			Version:        SchemaVersionV1,
			Timestamp:      nowStr,
		}}
		art.Policy = computePolicy(art.Checks, normalized.MinScore, normalized.FailOnSeverity)
		art.EvidenceScope = EvidenceScope{
			ExercisedNetwork: networkOffline,
			NetworkMode:      networkOffline,
			Notes:            []string{"Recipe failed strict parsing before semantic checks could run."},
		}
		return art, nil //nolint:nilerr // parse failure is reported as structured RCP-001 finding in artifact
	}

	art.SourceURL = rec.Source.URL
	art.SourceRef = rec.Source.Ref
	art.SourcePath = rec.Source.Path

	allowReserved := normalized.AllowFixtureOrigins &&
		rec.Evidence != nil &&
		rec.Evidence.Network == networkLocalFixture

	art.Checks = runAllChecks(ctx, rec, rawMap, allowReserved, normalized.Online, nowStr)
	art.Policy = computePolicy(art.Checks, normalized.MinScore, normalized.FailOnSeverity)
	art.EvidenceScope = buildEvidenceScope(rec, art.Checks, allowReserved, normalized.Online)
	return art, nil
}

func normalizeOptions(opts CheckOptions) (CheckOptions, error) {
	out := opts
	if out.Profile == "" {
		out.Profile = ProfilePR
	}
	if out.Profile != ProfilePR && out.Profile != ProfileOTE {
		return out, fmt.Errorf("unsupported profile %q (allowed: pr, ote)", out.Profile)
	}
	if out.MinScore == 0 {
		out.MinScore = DefaultMinScore
	}
	if out.MinScore < 0 || out.MinScore > MaxScore {
		return out, fmt.Errorf("min-score %d out of range [0, 100]", out.MinScore)
	}
	if out.FailOnSeverity == "" {
		out.FailOnSeverity = SeverityCritical
	}
	if !isValidSeverity(out.FailOnSeverity) {
		return out, fmt.Errorf("unsupported fail-on-severity %q", out.FailOnSeverity)
	}
	if out.ToolVersion == "" {
		out.ToolVersion = "dev"
	}
	if out.ToolCommit == "" {
		out.ToolCommit = "none"
	}
	if out.SDKVersion == "" {
		out.SDKVersion = "v0.2.0"
	}
	if out.Now == nil {
		out.Now = time.Now
	}
	return out, nil
}

func resolveRecipePath(workDir, recipePath string) (string, error) {
	if recipePath != "" && recipePath != "auto" && filepath.IsAbs(recipePath) {
		return recipePath, nil
	}
	if workDir == "" {
		workDir = "."
	}
	return DiscoverManifest(workDir, recipePath)
}

func isValidSeverity(s Severity) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

func runAllChecks(
	ctx context.Context,
	rec *Recipe,
	rawMap map[string]any,
	allowReserved bool,
	online bool,
	ts string,
) []CheckResult {
	checks := make([]CheckResult, 0, totalReadinessChecks)
	checks = append(checks,
		checkSchemaAndProject(rec, rawMap, allowReserved, ts),
		checkSourceProvenance(rec, ts),
		checkInstallPins(rec, ts),
		checkSecretHygiene(rec, rawMap, ts),
		checkEndpointURL(rec, allowReserved, ts),
		checkProtocolAndTransport(rec, ts),
		checkFunctionsAndTests(rec, ts),
		checkIdentityConsistency(rec, allowReserved, ts),
		checkLocalSDKFixture(ctx, rec, ts),
		checkLiveIdentity(rec, online, ts),
		checkLiveTransparency(rec, online, ts),
	)
	return checks
}

func newCheck(
	id, cat string,
	app Applicability,
	sev Severity,
	maxPts int,
	hardGate bool,
	ts string,
) CheckResult {
	return CheckResult{
		CheckID:       id,
		Category:      cat,
		Applicability: app,
		Severity:      sev,
		MaxPoints:     maxPts,
		HardGate:      hardGate,
		Version:       SchemaVersionV1,
		Timestamp:     ts,
	}
}

func checkSchemaAndProject(rec *Recipe, rawMap map[string]any, allowReserved bool, ts string) CheckResult {
	res := newCheck("RCP-001", categoryRecipe, ApplicabilityMandatory, SeverityCritical, checkWeightStandard, true, ts)
	if rec.SchemaVersion != SchemaVersionV1 {
		res.Status = StatusFail
		res.SourceLocation = "schema_version"
		res.Message = fmt.Sprintf("unsupported schema_version %q", rec.SchemaVersion)
		res.Remediation = fmt.Sprintf("set schema_version to %q", SchemaVersionV1)
		return res
	}
	if err := ValidateSchema(rawMap); err != nil {
		res.Status = StatusFail
		res.SourceLocation = "$"
		res.Message = err.Error()
		res.Remediation = "align recipe fields with the pinned ans-readiness.v1 JSON Schema"
		return res
	}
	if len(rec.Project.Name) < minProjectNameLen || len(rec.Project.Name) > maxProjectNameLen {
		res.Status = StatusFail
		res.SourceLocation = "project.name"
		res.Message = "project.name must be between 2 and 120 characters"
		res.Remediation = "provide a concise, neutral project name"
		return res
	}
	if rec.ANS.APIProfile != "v1" && rec.ANS.APIProfile != "v2" {
		res.Status = StatusFail
		res.SourceLocation = "ans.api_profile"
		res.Message = fmt.Sprintf("unsupported ans.api_profile %q", rec.ANS.APIProfile)
		res.Remediation = "set ans.api_profile to 'v1' or 'v2'"
		return res
	}
	if field, err := validateOptionalFields(rec, allowReserved); err != nil {
		res.Status = StatusFail
		res.SourceLocation = field
		res.Message = err.Error()
		res.Remediation = "use valid public HTTPS URLs and hostnames for optional recipe fields"
		return res
	}
	res.Status = StatusPass
	res.Points = res.MaxPoints
	res.Message = "recipe passes ans-readiness.v1 schema, project metadata, and API profile checks"
	return res
}

func validateOptionalFields(rec *Recipe, allowReserved bool) (string, error) {
	optionalURLs := []struct {
		field string
		val   string
	}{
		{"project.homepage", rec.Project.Homepage},
		{"project.docs_url", rec.Project.DocsURL},
		{"ans.base_url", rec.ANS.BaseURL},
		{"ans.transparency_url", rec.ANS.TransparencyURL},
	}
	for _, item := range optionalURLs {
		if item.val == "" {
			continue
		}
		if err := validatePublicHTTPSURL(item.val, false, allowReserved); err != nil {
			return item.field, err
		}
	}
	if rec.Evidence != nil {
		for idx, host := range rec.Evidence.Allowlist {
			if err := validateHost(host, allowReserved); err != nil {
				return fmt.Sprintf("evidence.allowlist[%d]", idx), err
			}
		}
	}
	return "", nil
}

func checkSourceProvenance(rec *Recipe, ts string) CheckResult {
	res := newCheck("RCP-002", categoryRecipe, ApplicabilityMandatory, SeverityHigh, checkWeightStandard, true, ts)
	if err := validatePublicHTTPSURL(rec.Source.URL, false, false); err != nil {
		res.Status = StatusFail
		res.SourceLocation = "source.url"
		res.Message = err.Error()
		res.Remediation = "provide a public HTTPS repository URL without embedded credentials"
		return res
	}
	shaRe := regexp.MustCompile(`^[0-9a-f]{40}$`)
	if rec.Source.Ref == UnresolvedRef {
		res.Status = StatusFail
		res.SourceLocation = "source.ref"
		res.Message = "source.ref is UNRESOLVED and cannot pass submitted readiness"
		res.Remediation = "pin an immutable 40-character lowercase Git commit SHA from a clean checkout"
		return res
	}
	if !shaRe.MatchString(rec.Source.Ref) {
		res.Status = StatusFail
		res.SourceLocation = "source.ref"
		res.Message = fmt.Sprintf("source.ref %q is not an immutable 40-character commit SHA", rec.Source.Ref)
		res.Remediation = "replace branch/tag/short hash with a 40-character lowercase Git commit SHA"
		return res
	}
	if rec.Source.Path != "" {
		if err := validateRelativePath(rec.Source.Path); err != nil {
			res.Status = StatusFail
			res.SourceLocation = "source.path"
			res.Message = err.Error()
			res.Remediation = "use a clean relative path without leading slash, backslashes, or '..'"
			return res
		}
	}
	res.Status = StatusPass
	res.Points = res.MaxPoints
	res.Message = "source repository URL, immutable commit SHA, and path are valid"
	return res
}

func checkInstallPins(rec *Recipe, ts string) CheckResult {
	res := newCheck("RCP-003", categoryRecipe, ApplicabilityMandatory, SeverityMedium, checkWeightStandard, false, ts)
	semverRe := regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	inst := rec.ANS.Install
	if !semverRe.MatchString(inst.Version) {
		res.Status = StatusFail
		res.SourceLocation = "ans.install.version"
		res.Message = fmt.Sprintf("ans.install.version %q is not a pinned semver version", inst.Version)
		res.Remediation = "pin an exact release version (for example v0.2.0)"
		return res
	}
	switch inst.Method {
	case installMethodSDK:
		if inst.Package == "" || inst.Binary != "" {
			res.Status = StatusFail
			res.SourceLocation = "ans.install"
			res.Message = "sdk install method requires package and forbids binary"
			res.Remediation = "set ans.install.package and omit ans.install.binary"
			return res
		}
	case installMethodCLI:
		if inst.Binary != "ans-cli" || inst.Package != "" || inst.DocsURL == "" {
			res.Status = StatusFail
			res.SourceLocation = "ans.install"
			res.Message = "cli install method requires binary='ans-cli', docs_url, and no package"
			res.Remediation = "set binary='ans-cli' and docs_url to the pinned release documentation"
			return res
		}
	default:
		res.Status = StatusFail
		res.SourceLocation = "ans.install.method"
		res.Message = fmt.Sprintf("unsupported install method %q", inst.Method)
		res.Remediation = "set ans.install.method to 'sdk' or 'cli'"
		return res
	}
	if inst.DocsURL != "" {
		if err := validatePublicHTTPSURL(inst.DocsURL, false, false); err != nil {
			res.Status = StatusFail
			res.SourceLocation = "ans.install.docs_url"
			res.Message = err.Error()
			res.Remediation = "use a public HTTPS URL for installation documentation"
			return res
		}
	}
	res.Status = StatusPass
	res.Points = res.MaxPoints
	res.Message = fmt.Sprintf("pinned %s installation (%s)", inst.Method, inst.Version)
	return res
}

func checkSecretHygiene(rec *Recipe, rawMap map[string]any, ts string) CheckResult {
	res := newCheck("RCP-004", categoryRecipe, ApplicabilityMandatory, SeverityCritical, checkWeightStandard, true, ts)
	secretRe := regexp.MustCompile(`(?i)(-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[0-9A-Za-z]{20,}|gho_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,}|(?:password|secret|api[_-]?key|token)\s*[:=]\s*[^\s]{6,})`)
	if field := findSecretField(rawMap, "$", secretRe); field != "" {
		res.Status = StatusFail
		res.SourceLocation = field
		res.Message = "manifest appears to contain a secret, private key, or credential value"
		res.Remediation = "remove secret values from the recipe; list only env var names in evidence.secrets_env"
		return res
	}
	envNameRe := regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	if rec.Evidence != nil {
		for idx, envName := range rec.Evidence.SecretsEnv {
			if !envNameRe.MatchString(envName) {
				res.Status = StatusFail
				res.SourceLocation = fmt.Sprintf("evidence.secrets_env[%d]", idx)
				res.Message = fmt.Sprintf("invalid secret env var name %q", envName)
				res.Remediation = "use UPPER_SNAKE_CASE environment variable names only"
				return res
			}
		}
	}
	res.Status = StatusPass
	res.Points = res.MaxPoints
	res.Message = "no embedded credentials or secret values detected"
	return res
}

func findSecretField(val any, path string, re *regexp.Regexp) string {
	switch v := val.(type) {
	case map[string]any:
		for k, child := range v {
			if hit := findSecretField(child, joinFieldPath(path, k), re); hit != "" {
				return hit
			}
		}
	case []any:
		for i, child := range v {
			if hit := findSecretField(child, fmt.Sprintf("%s[%d]", path, i), re); hit != "" {
				return hit
			}
		}
	case string:
		if re.MatchString(v) {
			return path
		}
	}
	return ""
}

func checkEndpointURL(rec *Recipe, allowReserved bool, ts string) CheckResult {
	res := newCheck("END-001", categoryEndpoint, ApplicabilityMandatory, SeverityCritical, checkWeightStandard, true, ts)
	if err := validatePublicHTTPSURL(rec.Endpoint.URL, true, allowReserved); err != nil {
		res.Status = StatusFail
		res.SourceLocation = fieldEndpointURL
		res.Message = err.Error()
		res.Remediation = "use an HTTPS endpoint URL with a valid public FQDN (or pass --allow-fixture-origins for local-fixture recipes)"
		return res
	}
	if rec.Endpoint.MetadataURL != "" {
		if err := validatePublicHTTPSURL(rec.Endpoint.MetadataURL, false, allowReserved); err != nil {
			res.Status = StatusFail
			res.SourceLocation = "endpoint.metadata_url"
			res.Message = err.Error()
			res.Remediation = "use a valid HTTPS metadata URL"
			return res
		}
	}
	res.Status = StatusPass
	res.Points = res.MaxPoints
	res.Message = "endpoint URL uses HTTPS and an approved host"
	return res
}

func checkProtocolAndTransport(rec *Recipe, ts string) CheckResult {
	res := newCheck("END-002", categoryEndpoint, ApplicabilityMandatory, SeverityHigh, checkWeightStandard, false, ts)
	if rec.Endpoint.Protocol != protocolMCP {
		res.Status = StatusFail
		res.SourceLocation = "endpoint.protocol"
		res.Message = fmt.Sprintf("unsupported protocol %q (v1 supports %s)", rec.Endpoint.Protocol, protocolMCP)
		res.Remediation = "set endpoint.protocol to 'MCP'"
		return res
	}
	if len(rec.Endpoint.Transports) == 0 {
		res.Status = StatusFail
		res.SourceLocation = "endpoint.transports"
		res.Message = "endpoint.transports must include STREAMABLE-HTTP"
		res.Remediation = "set endpoint.transports to [\"STREAMABLE-HTTP\"]"
		return res
	}
	seen := make(map[string]bool, len(rec.Endpoint.Transports))
	for idx, tr := range rec.Endpoint.Transports {
		if tr != transportStreamHTTP {
			res.Status = StatusFail
			res.SourceLocation = fmt.Sprintf("endpoint.transports[%d]", idx)
			res.Message = fmt.Sprintf("unsupported transport %q (v1 supports %s)", tr, transportStreamHTTP)
			res.Remediation = "use STREAMABLE-HTTP for v1 remote MCP recipes"
			return res
		}
		if seen[tr] {
			res.Status = StatusFail
			res.SourceLocation = fmt.Sprintf("endpoint.transports[%d]", idx)
			res.Message = fmt.Sprintf("duplicate transport %q", tr)
			res.Remediation = "list each supported transport once"
			return res
		}
		seen[tr] = true
	}
	res.Status = StatusPass
	res.Points = res.MaxPoints
	res.Message = "MCP protocol and STREAMABLE-HTTP transport are supported"
	return res
}

func checkFunctionsAndTests(rec *Recipe, ts string) CheckResult {
	res := newCheck("END-003", categoryEndpoint, ApplicabilityMandatory, SeverityMedium, checkWeightStandard, false, ts)
	if len(rec.Endpoint.Functions) > maxFunctionsCount {
		res.Status = StatusFail
		res.SourceLocation = "endpoint.functions"
		res.Message = fmt.Sprintf("declared functions count %d exceeds limit %d", len(rec.Endpoint.Functions), maxFunctionsCount)
		res.Remediation = "declare at most 32 functions"
		return res
	}
	funcIDRe := regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	funcNameRe := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	for i, fn := range rec.Endpoint.Functions {
		if !funcIDRe.MatchString(fn.ID) || !funcNameRe.MatchString(fn.Name) {
			res.Status = StatusFail
			res.SourceLocation = fmt.Sprintf("endpoint.functions[%d]", i)
			res.Message = fmt.Sprintf("invalid function id %q or name %q", fn.ID, fn.Name)
			res.Remediation = "use safe alphanumeric function IDs and names"
			return res
		}
	}
	if badField, badVal := findInvalidTestStep(rec.Tests); badField != "" {
		res.Status = StatusFail
		res.SourceLocation = badField
		res.Message = fmt.Sprintf("test step %q is not an allowlisted named runner ID", badVal)
		res.Remediation = "use an allowlisted named runner identifier without shell syntax"
		return res
	}
	res.Status = StatusPass
	res.Points = res.MaxPoints
	res.Message = "declared functions and named test step identifiers are valid"
	return res
}

func findInvalidTestStep(t Tests) (string, string) {
	setupAllowed := map[string]bool{
		"local-loopback-tls-mcpecho": true,
		"local-loopback-tls-mcp":     true,
		"manual-pre-registration":    true,
		"cli-pre-registration":       true,
	}
	verifyAllowed := map[string]bool{
		"ans-sdk-go-verify-server-tls-hook": true,
		"ans-cli-verify-offline":            true,
		"ans-sdk-verify-server":             true,
	}
	connectAllowed := map[string]bool{
		"mcp-streamable-http-echo": true,
		"mcp-streamable-http-call": true,
		"mcp-initialize-readonly":  true,
	}
	if !setupAllowed[t.Setup] {
		return "tests.setup", t.Setup
	}
	if !verifyAllowed[t.Verify] {
		return "tests.verify", t.Verify
	}
	if !connectAllowed[t.Connect] {
		return "tests.connect", t.Connect
	}
	return "", ""
}

func checkIdentityConsistency(rec *Recipe, allowReserved bool, ts string) CheckResult {
	res := newCheck("IDN-001", categoryIdentity, ApplicabilityMandatory, SeverityCritical, checkWeightStandard, true, ts)
	if err := validateHost(rec.Identity.Host, allowReserved); err != nil {
		res.Status = StatusFail
		res.SourceLocation = "identity.host"
		res.Message = err.Error()
		res.Remediation = "declare a valid lowercase FQDN for identity.host"
		return res
	}
	if _, err := models.NewFqdn(rec.Identity.Host); err != nil {
		res.Status = StatusFail
		res.SourceLocation = "identity.host"
		res.Message = fmt.Sprintf("SDK FQDN validation failed: %v", err)
		res.Remediation = "use a valid RFC 1123 FQDN"
		return res
	}
	if !strings.HasPrefix(rec.Identity.Version, "v") {
		res.Status = StatusFail
		res.SourceLocation = "identity.version"
		res.Message = fmt.Sprintf("identity.version %q must start with 'v'", rec.Identity.Version)
		res.Remediation = "set identity.version to vMAJOR.MINOR.PATCH"
		return res
	}
	if _, err := models.ParseVersion(rec.Identity.Version); err != nil {
		res.Status = StatusFail
		res.SourceLocation = "identity.version"
		res.Message = fmt.Sprintf("SDK version validation failed: %v", err)
		res.Remediation = "set identity.version to vMAJOR.MINOR.PATCH"
		return res
	}
	u, err := url.Parse(rec.Endpoint.URL)
	if err != nil {
		res.Status = StatusFail
		res.SourceLocation = fieldEndpointURL
		res.Message = fmt.Sprintf("invalid endpoint.url: %v", err)
		res.Remediation = "provide a valid HTTPS endpoint.url matching identity.host"
		return res
	}
	if !strings.EqualFold(u.Hostname(), rec.Identity.Host) {
		res.Status = StatusFail
		res.SourceLocation = fieldEndpointURL
		res.Message = fmt.Sprintf("endpoint host %q does not match identity.host %q", u.Hostname(), rec.Identity.Host)
		res.Remediation = "align endpoint.url host with identity.host"
		return res
	}
	res.Status = StatusPass
	res.Points = res.MaxPoints
	res.Message = fmt.Sprintf("identity %s (%s) matches endpoint host", rec.Identity.Host, rec.Identity.Version)
	return res
}

func checkLocalSDKFixture(ctx context.Context, rec *Recipe, ts string) CheckResult {
	res := newCheck("IDN-002", categoryIdentity, ApplicabilityMandatory, SeverityCritical, checkWeightIdentity, true, ts)
	if rec.Identity.Host == "" || rec.Identity.Version == "" {
		res.Status = StatusFail
		res.SourceLocation = "identity"
		res.Message = "cannot run local SDK fixture without identity.host and identity.version"
		res.Remediation = "provide valid identity.host and identity.version"
		return res
	}
	if err := runLocalIdentityFixture(ctx, rec.Identity.Host, rec.Identity.Version); err != nil {
		res.Status = StatusFail
		res.SourceLocation = "identity"
		res.Message = fmt.Sprintf("local SDK fixture verification failed: %v", err)
		res.Remediation = "fix identity host/version so ans-sdk-go VerifyServer can validate badge binding"
		return res
	}
	res.Status = StatusPass
	res.Points = res.MaxPoints
	res.EvidenceRef = "local-fixture:ans-sdk-go/verify"
	res.Message = "local SDK fixture passed positive badge binding and negative fingerprint/revoked fail-closed checks"
	return res
}

func checkLiveIdentity(rec *Recipe, online bool, ts string) CheckResult {
	res := newCheck("LIV-001", categoryLive, ApplicabilityUnsupported, SeverityHigh, 0, false, ts)
	if !online {
		res.Status = StatusNotRun
		res.Message = "live RA/DNS identity lookup not run in offline mode (online probes not yet supported)"
		res.Remediation = "no action required for offline readiness; read-only live checks will be enabled in a future release"
		return res
	}
	if rec.Identity.AgentID == "" || rec.ANS.BaseURL == "" {
		res.Status = StatusNotRun
		res.Message = "live RA lookup skipped: identity.agent_id and ans.base_url are not set, and online probes are not yet supported"
		res.Remediation = "no action required for offline readiness; read-only live checks will be enabled in a future release"
		return res
	}
	res.Status = StatusNotRun
	res.Message = "online RA/DNS read-only verification is not yet enabled in this SDK build"
	res.Remediation = "offline checks remain authoritative; do not treat offline results as live identity"
	return res
}

func checkLiveTransparency(rec *Recipe, online bool, ts string) CheckResult {
	res := newCheck("LIV-002", categoryLive, ApplicabilityUnsupported, SeverityHigh, 0, false, ts)
	if !online {
		res.Status = StatusNotRun
		res.Message = "live transparency log / SCITT check not run in offline mode (online probes not yet supported)"
		res.Remediation = "no action required for offline readiness; transparency log verification will be enabled in a future release"
		return res
	}
	if rec.ANS.TransparencyURL == "" {
		res.Status = StatusNotRun
		res.Message = "live transparency check skipped: ans.transparency_url is not set, and online probes are not yet supported"
		res.Remediation = "no action required for offline readiness; transparency log verification will be enabled in a future release"
		return res
	}
	res.Status = StatusNotRun
	res.Message = "online transparency log receipt/checkpoint verification is deferred pending upstream trust-store support"
	res.Remediation = "offline checks remain authoritative for PR readiness"
	return res
}

func computePolicy(checks []CheckResult, minScore int, failOn Severity) PolicySummary {
	summary := PolicySummary{
		MinScore:        minScore,
		FailOnSeverity:  failOn,
		PolicyPass:      true,
		HardGatesFailed: []string{},
		SeverityCounts: map[string]int{
			string(SeverityCritical): 0,
			string(SeverityHigh):     0,
			string(SeverityMedium):   0,
			string(SeverityLow):      0,
			string(SeverityInfo):     0,
		},
	}

	for _, c := range checks {
		if c.Applicability == ApplicabilityMandatory {
			summary.ApplicablePoints += c.MaxPoints
			if c.Status == StatusPass {
				summary.EarnedPoints += c.Points
			}
			if c.Status == StatusNotRun {
				summary.SkippedRequired++
				summary.PolicyPass = false
				summary.HardGatesFailed = append(summary.HardGatesFailed, c.CheckID)
			}
		} else if c.Status == StatusNotRun {
			summary.SkippedOptional++
		}

		if c.Status == StatusFail {
			summary.SeverityCounts[string(c.Severity)]++
			if c.HardGate || severityAtLeast(c.Severity, failOn) {
				summary.PolicyPass = false
				summary.HardGatesFailed = append(summary.HardGatesFailed, c.CheckID)
			}
		}
	}

	if summary.ApplicablePoints > 0 {
		summary.Score = (summary.EarnedPoints * MaxScore) / summary.ApplicablePoints
	}
	summary.Grade = scoreToGrade(summary.Score)
	summary.ReadinessPass = summary.PolicyPass && summary.Score >= minScore
	return summary
}

func severityAtLeast(got, threshold Severity) bool {
	rank := func(s Severity) int {
		switch s {
		case SeverityCritical:
			return severityRankCritical
		case SeverityHigh:
			return severityRankHigh
		case SeverityMedium:
			return severityRankMedium
		case SeverityLow:
			return severityRankLow
		case SeverityInfo:
			return severityRankInfo
		default:
			return severityRankInfo
		}
	}
	return rank(got) >= rank(threshold)
}

func scoreToGrade(score int) string {
	switch {
	case score >= GradeAThreshold:
		return "A"
	case score >= GradeBThreshold:
		return "B"
	case score >= GradeCThreshold:
		return "C"
	case score >= GradeDThreshold:
		return "D"
	default:
		return "F"
	}
}

func buildEvidenceScope(rec *Recipe, checks []CheckResult, allowReserved, online bool) EvidenceScope {
	declared := ""
	if rec.Evidence != nil {
		declared = rec.Evidence.Network
	}
	exercised := networkOffline
	if allowReserved {
		exercised = networkLocalFixture
	}
	recipePass := true
	for _, c := range checks {
		if c.Applicability == ApplicabilityMandatory && c.Status != StatusPass {
			recipePass = false
			break
		}
	}
	notes := []string{
		"Offline readiness proves recipe structure and local SDK fixture verification only; it does not attest live public DNS or ANS registration.",
	}
	if online {
		notes = append(notes, "Live OTE checks remain NOT_RUN/unsupported in this build and are not counted as passes.")
	}
	return EvidenceScope{
		RecipeTested:         recipePass,
		ClientTested:         false,
		LiveIdentityVerified: false,
		LiveEvidenceStale:    false,
		DeclaredNetwork:      declared,
		ExercisedNetwork:     exercised,
		NetworkMode:          exercised,
		Notes:                notes,
	}
}

func validatePublicHTTPSURL(raw string, rejectQuery, allowReserved bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("URL scheme %q is not allowed; must be https", u.Scheme)
	}
	if u.User != nil {
		return errors.New("URL must not contain embedded credentials")
	}
	if u.Fragment != "" {
		return errors.New("URL must not contain a fragment")
	}
	if rejectQuery && u.RawQuery != "" {
		return errors.New("endpoint URL must not contain query parameters")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("URL is missing a host")
	}
	return validateHost(host, allowReserved)
}

func validateHost(host string, allowReserved bool) error {
	if host != strings.ToLower(host) || strings.HasSuffix(host, ".") {
		return fmt.Errorf("host %q must be a lowercase FQDN without a trailing dot", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		return fmt.Errorf("IP literal host %q is not permitted", host)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("private/local host %q is not permitted", host)
	}
	labels := strings.Split(host, ".")
	if len(labels) < minHostLabels {
		return fmt.Errorf("host %q must be a fully qualified domain name", host)
	}
	labelRe := regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	for _, lbl := range labels {
		if !labelRe.MatchString(lbl) {
			return fmt.Errorf("host %q contains invalid DNS label %q", host, lbl)
		}
	}
	if isReservedTestDomain(host) && !allowReserved {
		return fmt.Errorf("reserved test domain %q is not permitted for a live submitted recipe", host)
	}
	return nil
}

func isReservedTestDomain(host string) bool {
	if host == "example.com" || host == "example.net" || host == "example.org" {
		return true
	}
	for _, suffix := range []string{".example", ".example.com", ".example.net", ".example.org", ".invalid", ".test"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func validateRelativePath(p string) error {
	if strings.ContainsRune(p, 0) || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") {
		return fmt.Errorf("source.path %q must be a clean relative forward-slash path", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("source.path %q contains disallowed path segment %q", p, seg)
		}
	}
	return nil
}
