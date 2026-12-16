// SPDX-License-Identifier: Apache-2.0

// Package readiness implements the official ANS connector readiness check
// engine, strict recipe parsing, policy evaluation, and versioned evidence
// artifact generation.
package readiness

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/jsonschema-go/jsonschema"
)

const (
	// SchemaVersionV1 is the canonical schema_version literal for v1 recipes.
	SchemaVersionV1 = "ans-readiness.v1"

	// SchemaDigestV1 is the pinned SHA-256 hex digest of the canonical
	// ans-readiness.v1.schema.json shared with agentnameservice/ans-connectors.
	SchemaDigestV1 = "78fa69a0c7d3eb4af99bdeefae28b2cf3e1ede777e9863f12f22bce92f7d5015"

	// ArtifactSchemaV1 is the version literal for readiness-artifact.json.
	ArtifactSchemaV1 = "ans-readiness-artifact.v1"

	// UnresolvedRef is the placeholder allowed only in starter templates.
	UnresolvedRef = "UNRESOLVED"

	// SpecBaselineRef is the pinned ans-spec commit referenced by this checker.
	SpecBaselineRef = "f74d43aa8a5b2c7e33f8eb9f257a493b66481d18"

	// ReferenceBaselineVersion is the pinned ANS reference release baseline.
	ReferenceBaselineVersion = "v0.2.1"

	schemaV1File = "schemas/ans-readiness.v1.schema.json"
)

// ErrUnsupportedSchemaVersion indicates an unknown readiness schema version.
var ErrUnsupportedSchemaVersion = errors.New("unsupported readiness schema version")

// ErrSchemaDigestMismatch indicates the embedded schema bytes do not match
// the pinned immutable SHA-256 digest.
var ErrSchemaDigestMismatch = errors.New("embedded schema digest mismatch")

//go:embed schemas/ans-readiness.v1.schema.json
var embeddedSchemas embed.FS

// SchemaBytes returns the embedded JSON Schema bytes for version after
// verifying their SHA-256 digest against the pinned immutable digest.
func SchemaBytes(version string) ([]byte, error) {
	if version == "" {
		version = SchemaVersionV1
	}
	if version != SchemaVersionV1 {
		return nil, fmt.Errorf("%w: %q (supported: %q)", ErrUnsupportedSchemaVersion, version, SchemaVersionV1)
	}
	data, err := embeddedSchemas.ReadFile(schemaV1File)
	if err != nil {
		return nil, fmt.Errorf("read embedded schema: %w", err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != SchemaDigestV1 {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrSchemaDigestMismatch, got, SchemaDigestV1)
	}
	return data, nil
}

// SchemaDigest returns the verified SHA-256 hex digest of the pinned schema.
func SchemaDigest(version string) (string, error) {
	if _, err := SchemaBytes(version); err != nil {
		return "", err
	}
	return SchemaDigestV1, nil
}

// ValidateSchema validates a parsed JSON/YAML manifest map against the pinned
// embedded ans-readiness.v1 JSON Schema (Draft 2020-12).
func ValidateSchema(rawMap map[string]any) error {
	data, err := SchemaBytes(SchemaVersionV1)
	if err != nil {
		return err
	}
	var s jsonschema.Schema
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("unmarshal embedded schema: %w", err)
	}
	resolved, err := s.Resolve(nil)
	if err != nil {
		return fmt.Errorf("resolve embedded schema: %w", err)
	}
	if err := resolved.Validate(rawMap); err != nil {
		return fmt.Errorf("schema validation failed: %w", err)
	}
	return nil
}
