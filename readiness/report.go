// SPDX-License-Identifier: Apache-2.0

package readiness

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Render formats an Artifact into text, json, markdown, or sarif bytes.
func Render(art *Artifact, format OutputFormat) ([]byte, error) {
	switch format {
	case FormatText:
		return []byte(renderText(art)), nil
	case FormatJSON:
		return renderJSON(art)
	case FormatMarkdown:
		return []byte(renderMarkdown(art)), nil
	case FormatSARIF:
		return renderSARIF(art)
	default:
		return nil, fmt.Errorf("unsupported output format %q (allowed: text, json, markdown, sarif)", format)
	}
}

// RenderDoctor formats a prerequisite and remediation summary for `readiness doctor`.
func RenderDoctor(art *Artifact) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ANS Readiness Doctor (%s)\n", art.RecipePath)
	fmt.Fprintf(&b, "Score: %d/100 (Grade %s) | Policy: %s | Readiness: %s\n\n",
		art.Policy.Score, art.Policy.Grade, passLabel(art.Policy.PolicyPass), passLabel(art.Policy.ReadinessPass))

	issues := 0
	for _, c := range art.Checks {
		if c.Status == StatusPass || c.Status == StatusNotApplicable {
			continue
		}
		issues++
		fmt.Fprintf(&b, "- [%s] %s (%s/%s): %s\n", c.Status, c.CheckID, c.Severity, c.Applicability, c.Message)
		if c.SourceLocation != "" {
			fmt.Fprintf(&b, "  field: %s\n", c.SourceLocation)
		}
		if c.Remediation != "" {
			fmt.Fprintf(&b, "  fix:   %s\n", c.Remediation)
		}
	}
	if issues == 0 {
		b.WriteString("All checks passed; no action items.\n")
	}
	return b.String()
}

func renderText(art *Artifact) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ANS Readiness Check (%s)\n", art.SchemaVersion)
	fmt.Fprintf(&b, "Recipe:    %s (sha256:%s)\n", art.RecipePath, art.RecipeSHA256)
	fmt.Fprintf(&b, "Profile:   %s (online=%t)\n", art.Profile, art.Online)
	fmt.Fprintf(&b, "Score:     %d/100 (Grade %s, %d/%d pts, threshold=%d)\n",
		art.Policy.Score, art.Policy.Grade, art.Policy.EarnedPoints, art.Policy.ApplicablePoints, art.Policy.MinScore)
	fmt.Fprintf(&b, "Verdict:   policy=%s readiness=%s\n",
		passLabel(art.Policy.PolicyPass), passLabel(art.Policy.ReadinessPass))
	fmt.Fprintf(&b, "Scope:     recipe_tested=%t client_tested=%t live_identity_verified=%t\n\n",
		art.EvidenceScope.RecipeTested, art.EvidenceScope.ClientTested, art.EvidenceScope.LiveIdentityVerified)

	for _, c := range art.Checks {
		fmt.Fprintf(&b, "[%-7s] %-7s (%-8s) %s\n", c.Status, c.CheckID, c.Severity, c.Message)
		if c.Status == StatusFail && c.Remediation != "" {
			fmt.Fprintf(&b, "          remediation: %s\n", c.Remediation)
		}
	}
	return b.String()
}

func renderJSON(art *Artifact) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(art); err != nil {
		return nil, fmt.Errorf("encode readiness json: %w", err)
	}
	return buf.Bytes(), nil
}

func renderMarkdown(art *Artifact) string {
	var b strings.Builder
	b.WriteString("## ANS Readiness Check\n\n")
	fmt.Fprintf(&b, "- **Verdict:** policy `%s`, readiness `%s`\n",
		passLabel(art.Policy.PolicyPass), passLabel(art.Policy.ReadinessPass))
	fmt.Fprintf(&b, "- **Score:** `%d/100` (Grade `%s`, `%d/%d` pts, min `%d`)\n",
		art.Policy.Score, art.Policy.Grade, art.Policy.EarnedPoints, art.Policy.ApplicablePoints, art.Policy.MinScore)
	fmt.Fprintf(&b, "- **Evidence scope:** `recipe_tested=%t`, `client_tested=%t`, `live_identity_verified=%t`\n",
		art.EvidenceScope.RecipeTested, art.EvidenceScope.ClientTested, art.EvidenceScope.LiveIdentityVerified)
	fmt.Fprintf(&b, "- **Recipe SHA-256:** `%s`\n\n", art.RecipeSHA256)

	b.WriteString("| Check | Status | Severity | Points | Message |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, c := range art.Checks {
		msg := strings.ReplaceAll(c.Message, "|", "\\|")
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%d/%d` | %s |\n",
			c.CheckID, c.Status, c.Severity, c.Points, c.MaxPoints, msg)
	}
	return b.String()
}

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type sarifResult struct {
	RuleID  string       `json:"ruleId"`
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

func renderSARIF(art *Artifact) ([]byte, error) {
	results := make([]sarifResult, 0)
	for _, c := range art.Checks {
		if c.Status != StatusFail && c.Status != StatusWarn {
			continue
		}
		level := "warning"
		if c.Status == StatusFail {
			level = "error"
		}
		msg := c.Message
		if c.Remediation != "" {
			msg = msg + " — " + c.Remediation
		}
		results = append(results, sarifResult{
			RuleID:  c.CheckID,
			Level:   level,
			Message: sarifMessage{Text: msg},
		})
	}
	doc := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:    "ans-cli readiness",
					Version: art.ToolVersion,
				},
			},
			Results: results,
		}},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("encode sarif: %w", err)
	}
	return buf.Bytes(), nil
}

func passLabel(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}
