// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/agentnameservice/ans-sdk-go/readiness"
)

const (
	defaultReadinessOutputMode = 0o600
	defaultReadinessDirMode    = 0o750
)

func buildReadinessCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "readiness",
		Short: "Check ANS connector recipe readiness before registration",
		Long: `Validate ans.json or ans.yaml connector recipes offline, generate
versioned readiness-artifact.json evidence, diagnose missing prerequisites,
and inspect the pinned ans-readiness.v1 schema.`,
	}

	cmd.AddCommand(
		buildReadinessCheckCmd(),
		buildReadinessDoctorCmd(),
		buildReadinessSchemaCmd(),
	)
	return cmd
}

func buildReadinessCheckCmd() *cobra.Command {
	var (
		recipePath          string
		profileStr          string
		online              bool
		formatStr           string
		outputPath          string
		artifactPath        string
		minScore            int
		failOnSeverity      string
		allowFixtureOrigins bool
	)

	cmd := &cobra.Command{
		Use:          "check",
		Short:        "Run readiness checks against an ans.json or ans.yaml recipe",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(c *cobra.Command, _ []string) error {
			return runReadinessCheck(c, readinessCheckParams{
				recipePath:          recipePath,
				profile:             readiness.Profile(profileStr),
				online:              online,
				format:              readiness.OutputFormat(formatStr),
				outputPath:          outputPath,
				artifactPath:        artifactPath,
				minScore:            minScore,
				failOnSeverity:      readiness.Severity(failOnSeverity),
				allowFixtureOrigins: allowFixtureOrigins,
			})
		},
	}

	cmd.Flags().StringVar(&recipePath, "recipe", "auto", "Path to ans.json or ans.yaml (default: auto-detect at cwd)")
	cmd.Flags().StringVar(&profileStr, "profile", string(readiness.ProfilePR), "Policy profile: pr or ote")
	cmd.Flags().BoolVar(&online, "online", false, "Enable optional read-only online checks (disabled by default)")
	cmd.Flags().StringVar(&formatStr, "format", string(readiness.FormatText), "Report format: text, json, markdown, or sarif")
	cmd.Flags().StringVar(&outputPath, "output", "", "Optional file path to write the rendered report")
	cmd.Flags().StringVar(&artifactPath, "artifact", "", "Optional file path to write readiness-artifact.json")
	cmd.Flags().IntVar(&minScore, "min-score", readiness.DefaultMinScore, "Minimum readiness score (0-100) required to pass")
	cmd.Flags().StringVar(&failOnSeverity, "fail-on-severity", string(readiness.SeverityCritical), "Minimum failing severity that blocks policy")
	cmd.Flags().BoolVar(&allowFixtureOrigins, "allow-fixture-origins", false, "Allow RFC 2606 reserved domains for local-fixture recipes")

	return cmd
}

type readinessCheckParams struct {
	recipePath          string
	profile             readiness.Profile
	online              bool
	format              readiness.OutputFormat
	outputPath          string
	artifactPath        string
	minScore            int
	failOnSeverity      readiness.Severity
	allowFixtureOrigins bool
}

func runReadinessCheck(cmd *cobra.Command, p readinessCheckParams) error {
	format := p.format
	if viper.GetBool("json") && !cmd.Flags().Changed("format") {
		format = readiness.FormatJSON
	}

	art, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{
		RecipePath:          p.recipePath,
		Profile:             p.profile,
		Online:              p.online,
		MinScore:            p.minScore,
		FailOnSeverity:      p.failOnSeverity,
		AllowFixtureOrigins: p.allowFixtureOrigins,
		ToolVersion:         version,
		ToolCommit:          commit,
		SDKVersion:          version,
	})
	if err != nil {
		return err
	}

	rendered, err := readiness.Render(art, format)
	if err != nil {
		return &readiness.ExitError{Code: readiness.ExitCodeInvalidInput, Err: err}
	}

	if p.outputPath != "" {
		if err := writeReportFile(p.outputPath, rendered); err != nil {
			return &readiness.ExitError{Code: readiness.ExitCodeInvalidInput, Err: err}
		}
	} else {
		_, _ = cmd.OutOrStdout().Write(rendered)
	}

	if p.artifactPath != "" {
		artBytes, err := readiness.Render(art, readiness.FormatJSON)
		if err != nil {
			return &readiness.ExitError{Code: readiness.ExitCodeInvalidInput, Err: err}
		}
		if err := writeReportFile(p.artifactPath, artBytes); err != nil {
			return &readiness.ExitError{Code: readiness.ExitCodeInvalidInput, Err: err}
		}
	}

	if !art.Policy.ReadinessPass {
		return &readiness.ExitError{
			Code: readiness.ExitCodePolicyFailure,
			Err: fmt.Errorf("readiness check failed (score=%d/%d, policy_pass=%t, readiness_pass=%t)",
				art.Policy.Score, art.Policy.MinScore, art.Policy.PolicyPass, art.Policy.ReadinessPass),
		}
	}
	return nil
}

func buildReadinessDoctorCmd() *cobra.Command {
	var (
		recipePath          string
		allowFixtureOrigins bool
	)

	cmd := &cobra.Command{
		Use:          "doctor",
		Short:        "Inspect missing prerequisites and actionable fixes for a recipe",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(c *cobra.Command, _ []string) error {
			art, err := readiness.Evaluate(context.Background(), readiness.CheckOptions{
				RecipePath:          recipePath,
				Profile:             readiness.ProfilePR,
				AllowFixtureOrigins: allowFixtureOrigins,
				ToolVersion:         version,
				ToolCommit:          commit,
				SDKVersion:          version,
			})
			if err != nil {
				return err
			}
			if viper.GetBool("json") {
				out, err := readiness.Render(art, readiness.FormatJSON)
				if err != nil {
					return &readiness.ExitError{Code: readiness.ExitCodeInvalidInput, Err: err}
				}
				_, _ = c.OutOrStdout().Write(out)
			} else {
				_, _ = fmt.Fprint(c.OutOrStdout(), readiness.RenderDoctor(art))
			}
			if !art.Policy.ReadinessPass {
				return &readiness.ExitError{
					Code: readiness.ExitCodePolicyFailure,
					Err:  errors.New("readiness doctor found blocking issues"),
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&recipePath, "recipe", "auto", "Path to ans.json or ans.yaml (default: auto-detect at cwd)")
	cmd.Flags().BoolVar(&allowFixtureOrigins, "allow-fixture-origins", false, "Allow RFC 2606 reserved domains for local-fixture recipes")
	return cmd
}

func buildReadinessSchemaCmd() *cobra.Command {
	var (
		schemaVersion string
		showDigest    bool
	)

	cmd := &cobra.Command{
		Use:   "schema",
		Short: "Print the pinned embedded readiness JSON Schema or its SHA-256 digest",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			data, err := readiness.SchemaBytes(schemaVersion)
			if err != nil {
				return &readiness.ExitError{Code: readiness.ExitCodeInvalidInput, Err: err}
			}
			digest, err := readiness.SchemaDigest(schemaVersion)
			if err != nil {
				return &readiness.ExitError{Code: readiness.ExitCodeInvalidInput, Err: err}
			}
			if showDigest {
				if viper.GetBool("json") {
					payload := map[string]string{
						"schema_version": readiness.SchemaVersionV1,
						"sha256":         digest,
					}
					b, err := json.MarshalIndent(payload, "", "  ")
					if err != nil {
						return err
					}
					_, _ = fmt.Fprintln(c.OutOrStdout(), string(b))
					return nil
				}
				_, _ = fmt.Fprintf(c.OutOrStdout(), "%s  %s\n", digest, readiness.SchemaVersionV1)
				return nil
			}
			_, _ = c.OutOrStdout().Write(data)
			return nil
		},
	}

	cmd.Flags().StringVar(&schemaVersion, "version", readiness.SchemaVersionV1, "Schema version to print")
	cmd.Flags().BoolVar(&showDigest, "digest", false, "Print the verified SHA-256 digest instead of the full schema")
	return cmd
}

func writeReportFile(dest string, data []byte) error {
	clean := filepath.Clean(dest)
	if err := os.MkdirAll(filepath.Dir(clean), defaultReadinessDirMode); err != nil {
		return fmt.Errorf("create report directory: %w", err)
	}
	if err := os.WriteFile(clean, data, defaultReadinessOutputMode); err != nil {
		return fmt.Errorf("write report %q: %w", clean, err)
	}
	return nil
}
