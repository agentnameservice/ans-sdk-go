// SPDX-License-Identifier: Apache-2.0

package readiness

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/agentnameservice/ans-sdk-go/models"
	"github.com/agentnameservice/ans-sdk-go/verify"
)

const (
	fixtureTLogHost        = "tlog.fixture.ans.example"
	fixtureBadgeURL        = "https://" + fixtureTLogHost + "/v1/agents/readiness-fixture"
	fixtureSerialBits      = 128
	fixtureWrongFPHex      = "SHA256:0000000000000000000000000000000000000000000000000000000000000000"
	fixtureCertValidWindow = time.Hour
)

// runLocalIdentityFixture exercises the real ans-sdk-go verify.NewAnsVerifier
// against an ephemeral in-memory leaf certificate for host/version, proving:
//  1. Active badge with matching fingerprint -> OutcomeVerified.
//  2. Active badge with mismatched fingerprint -> rejected (fail-closed).
//  3. Revoked badge with matching fingerprint -> rejected (fail-closed).
//
// All artifacts are ephemeral and local-fixture scoped; this never claims
// live public DNS ownership or live ANS registration.
func runLocalIdentityFixture(ctx context.Context, host, versionStr string) error {
	ver, err := models.ParseVersion(versionStr)
	if err != nil {
		return fmt.Errorf("parse identity version %q: %w", versionStr, err)
	}
	leaf, err := generateEphemeralLeafCert(host)
	if err != nil {
		return err
	}
	certID := verify.CertIdentityFromX509(leaf)
	fp := verify.CertFingerprintFromDER(leaf.Raw).String()

	dnsRec := verify.AnsBadgeRecord{
		FormatVersion: "ans-badge1",
		Version:       &ver,
		URL:           fixtureBadgeURL,
	}

	// 1. Positive case: active badge with matching server cert fingerprint.
	posBadge := buildFixtureBadge(host, versionStr, models.BadgeStatusActive, fp)
	posVerifier := verify.NewAnsVerifier(
		verify.WithDNSResolver(verify.NewMockDNSResolver().WithRecords(host, []verify.AnsBadgeRecord{dnsRec})),
		verify.WithTlogClient(verify.NewMockTransparencyLogClient().WithBadge(fixtureBadgeURL, posBadge)),
		verify.WithFailurePolicy(verify.FailClosed),
		verify.WithTrustedRADomains([]string{fixtureTLogHost}),
	)
	posOut := posVerifier.VerifyServer(ctx, host, certID)
	if posOut == nil || posOut.Type != verify.OutcomeVerified {
		return errors.New("positive local SDK fixture verification failed")
	}

	// 2. Negative case: mismatched certificate fingerprint must fail closed.
	badFPBadge := buildFixtureBadge(host, versionStr, models.BadgeStatusActive, fixtureWrongFPHex)
	badFPVerifier := verify.NewAnsVerifier(
		verify.WithDNSResolver(verify.NewMockDNSResolver().WithRecords(host, []verify.AnsBadgeRecord{dnsRec})),
		verify.WithTlogClient(verify.NewMockTransparencyLogClient().WithBadge(fixtureBadgeURL, badFPBadge)),
		verify.WithFailurePolicy(verify.FailClosed),
		verify.WithTrustedRADomains([]string{fixtureTLogHost}),
	)
	if out := badFPVerifier.VerifyServer(ctx, host, certID); out == nil || out.IsSuccess() {
		return errors.New("negative fingerprint-mismatch fixture unexpectedly succeeded")
	}

	// 3. Negative case: revoked badge must fail closed.
	revBadge := buildFixtureBadge(host, versionStr, models.BadgeStatusRevoked, fp)
	revVerifier := verify.NewAnsVerifier(
		verify.WithDNSResolver(verify.NewMockDNSResolver().WithRecords(host, []verify.AnsBadgeRecord{dnsRec})),
		verify.WithTlogClient(verify.NewMockTransparencyLogClient().WithBadge(fixtureBadgeURL, revBadge)),
		verify.WithFailurePolicy(verify.FailClosed),
		verify.WithTrustedRADomains([]string{fixtureTLogHost}),
	)
	if out := revVerifier.VerifyServer(ctx, host, certID); out == nil || out.IsSuccess() {
		return errors.New("negative revoked-badge fixture unexpectedly succeeded")
	}

	return nil
}

func generateEphemeralLeafCert(host string) (*x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral key: %w", err)
	}
	limit := new(big.Int).Lsh(big.NewInt(1), fixtureSerialBits)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(fixtureCertValidWindow),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create ephemeral cert: %w", err)
	}
	return x509.ParseCertificate(der)
}

func buildFixtureBadge(host, version string, status models.BadgeStatus, serverFP string) *models.Badge {
	now := time.Now().UTC()
	return &models.Badge{
		Status:        status,
		SchemaVersion: "V1",
		Payload: models.BadgePayload{
			LogID: "local-readiness-fixture",
			Producer: models.Producer{
				KeyID:     "local-fixture-key",
				Signature: "local-fixture-unsigned",
				Event: models.AgentEvent{
					ANSID:   "readiness-fixture",
					ANSName: "ans://" + version + "." + host,
					Agent: models.AgentInfo{
						Host:    host,
						Name:    "ANS Readiness Local Fixture",
						Version: version,
					},
					Attestations: models.Attestations{
						DomainValidation: "LOCAL-FIXTURE",
						ServerCerts: []models.AttestedCert{{
							Fingerprint: serverFP,
							Type:        string(models.CertTypeX509DVServer),
						}},
					},
					IssuedAt:  now,
					Timestamp: now,
				},
			},
		},
	}
}
