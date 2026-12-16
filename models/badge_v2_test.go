package models

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func loadBadgeFixture(t *testing.T, path string) *Badge {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var b Badge
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return &b
}

// TestBadgeUnmarshalNormalizesBothSchemas proves that the V1 fixture (singular
// certs, map DNS) and the V2 fixture (cert arrays, typed DNS records) decode
// into the same version-neutral Attestations shape.
func TestBadgeUnmarshalNormalizesBothSchemas(t *testing.T) {
	notAfterA := time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name          string
		fixture       string
		schemaVersion string
		wantServer    []AttestedCert
		wantIdentity  []AttestedCert
		wantDNS       []DNSRecordAttestation
		wantHashes    map[string]string
	}{
		{
			name:          "V1 singular certs and map DNS",
			fixture:       "testdata/badge-v1.json",
			schemaVersion: "V1",
			wantServer:    []AttestedCert{{Fingerprint: "v1-srv-fp", Type: "X509-DV-SERVER"}},
			wantIdentity:  []AttestedCert{{Fingerprint: "v1-id-fp", Type: "X509-OV-CLIENT"}},
			wantDNS:       []DNSRecordAttestation{{Name: "_ans.agent.example.com", Data: "txt-data"}},
		},
		{
			name:          "V2 cert arrays and typed DNS",
			fixture:       "testdata/badge-v2.json",
			schemaVersion: "V2",
			wantServer: []AttestedCert{
				{Fingerprint: "v2-srv-fp-a", Type: "X509-DV-SERVER", NotAfter: &notAfterA},
				{Fingerprint: "v2-srv-fp-b", Type: "X509-DV-SERVER", NotAfter: ptrTime(time.Date(2027, 8, 1, 0, 0, 0, 0, time.UTC))},
			},
			wantIdentity: []AttestedCert{{Fingerprint: "v2-id-fp-a", Type: "X509-OV-CLIENT", NotAfter: &notAfterA}},
			wantDNS: []DNSRecordAttestation{
				{Name: "_ans.agent.example.com", Data: "txt-data", Type: "TXT"},
				{Name: "_443._tcp.agent.example.com", Data: "3 1 1 1a2b3c4d5e6f7a8b1a2b3c4d5e6f7a8b1a2b3c4d5e6f7a8b1a2b3c4d5e6f7a8b", Type: "TLSA", DNSSECVerified: true},
			},
			wantHashes: map[string]string{"agent.json": "sha256-abc"},
		},
		{
			name:          "V1 rotation arrays with notAfter, the shape the hosted log serves",
			fixture:       "testdata/badge-v1-rotation.json",
			schemaVersion: "V1",
			wantServer: []AttestedCert{
				{Fingerprint: "SHA256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210", Type: "X509-DV-SERVER", NotAfter: ptrTime(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))},
				{Fingerprint: "SHA256:1a2b3c4d5e6f7a8b1a2b3c4d5e6f7a8b1a2b3c4d5e6f7a8b1a2b3c4d5e6f7a8b", Type: "X509-DV-SERVER", NotAfter: &notAfterA},
			},
			wantIdentity: []AttestedCert{{Fingerprint: "SHA256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Type: "X509-OV-CLIENT", NotAfter: &notAfterA}},
			wantDNS: []DNSRecordAttestation{
				{Name: "_443._tcp.agent.example.com", Data: "3 1 1 1a2b3c4d5e6f7a8b1a2b3c4d5e6f7a8b1a2b3c4d5e6f7a8b1a2b3c4d5e6f7a8b"},
				{Name: "_ans-badge.agent.example.com", Data: "v=ans-badge1; version=v1.0.0; url=https://transparency.example.com/v1/agents/ans-003"},
				{Name: "_ans.agent.example.com", Data: "v=ans1; version=v1.0.0; p=a2a; mode=direct; url=https://agent.example.com/a2a"},
			},
			wantHashes: map[string]string{"A2A": "SHA256:9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := loadBadgeFixture(t, tt.fixture)
			if b.SchemaVersion != tt.schemaVersion {
				t.Errorf("SchemaVersion = %q, want %q", b.SchemaVersion, tt.schemaVersion)
			}
			att := b.Payload.Producer.Event.Attestations
			if att.DomainValidation != "ACME-DNS-01" {
				t.Errorf("DomainValidation = %q", att.DomainValidation)
			}
			assertCerts(t, "ServerCerts", att.ServerCerts, tt.wantServer)
			assertCerts(t, "IdentityCerts", att.IdentityCerts, tt.wantIdentity)
			assertDNSRecords(t, att.DNSRecordsProvisioned, tt.wantDNS)
			for k, want := range tt.wantHashes {
				if got := att.MetadataHashes[k]; got != want {
					t.Errorf("MetadataHashes[%q] = %q, want %q", k, got, want)
				}
			}
		})
	}
}

func assertCerts(t *testing.T, field string, got, want []AttestedCert) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s = %+v, want %+v", field, got, want)
	}
	for i := range want {
		if got[i].Fingerprint != want[i].Fingerprint || got[i].Type != want[i].Type {
			t.Errorf("%s[%d] = %+v, want %+v", field, i, got[i], want[i])
		}
		switch {
		case want[i].NotAfter == nil && got[i].NotAfter != nil:
			t.Errorf("%s[%d].NotAfter = %v, want nil", field, i, got[i].NotAfter)
		case want[i].NotAfter != nil && (got[i].NotAfter == nil || !got[i].NotAfter.Equal(*want[i].NotAfter)):
			t.Errorf("%s[%d].NotAfter = %v, want %v", field, i, got[i].NotAfter, want[i].NotAfter)
		}
	}
}

func assertDNSRecords(t *testing.T, got, want []DNSRecordAttestation) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("DNSRecordsProvisioned = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("DNSRecordsProvisioned[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

// TestBadgeUnmarshalV1Variants covers the V1 layouts the schema allows: the
// rotation arrays override the singular entry, map keys sort deterministically,
// and a missing schemaVersion is read as V1.
func TestBadgeUnmarshalV1Variants(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		wantServer []string
		wantDNS    []DNSRecordAttestation
	}{
		{
			name: "validServerCerts wins over singular serverCert",
			raw: `{"schemaVersion":"V1","payload":{"producer":{"event":{"attestations":{
				"serverCert":{"fingerprint":"old","type":"X509-DV-SERVER"},
				"validServerCerts":[{"fingerprint":"a","type":"X509-DV-SERVER","notAfter":"2027-01-01T00:00:00Z"},{"fingerprint":"b","type":"X509-DV-SERVER"}]
			}}}}}`,
			wantServer: []string{"a", "b"},
		},
		{
			name:       "missing schemaVersion decodes as V1",
			raw:        `{"payload":{"producer":{"event":{"attestations":{"serverCert":{"fingerprint":"legacy","type":"X509-DV-SERVER"}}}}}}`,
			wantServer: []string{"legacy"},
		},
		{
			name: "map DNS records sort by name",
			raw: `{"schemaVersion":"V1","payload":{"producer":{"event":{"attestations":{
				"dnsRecordsProvisioned":{"_ans-badge.x":"b","_ans.x":"a"}
			}}}}}`,
			wantDNS: []DNSRecordAttestation{{Name: "_ans-badge.x", Data: "b"}, {Name: "_ans.x", Data: "a"}},
		},
		{
			name: "empty attestations object",
			raw:  `{"schemaVersion":"V1","payload":{"producer":{"event":{"attestations":{}}}}}`,
		},
		{
			name: "absent attestations",
			raw:  `{"schemaVersion":"V1","payload":{"producer":{"event":{}}}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b Badge
			if err := json.Unmarshal([]byte(tt.raw), &b); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got := b.ServerCertFingerprints(); !equalStrings(got, tt.wantServer) {
				t.Errorf("ServerCertFingerprints = %v, want %v", got, tt.wantServer)
			}
			assertDNSRecords(t, b.Payload.Producer.Event.Attestations.DNSRecordsProvisioned, tt.wantDNS)
		})
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestBadgeVersionWithoutAttestations(t *testing.T) {
	for _, tt := range []struct {
		version string
		wantErr bool
	}{
		{"V0", true},
		{"V1", false},
		{"V2", false},
		{"V3", true},
	} {
		for _, event := range []string{`{}`, `{"attestations":null}`, `{"attestations":{}}`} {
			t.Run(tt.version+"/"+event, func(t *testing.T) {
				raw := `{"schemaVersion":"` + tt.version + `","payload":{"producer":{"event":` + event + `}}}`
				var b Badge
				err := json.Unmarshal([]byte(raw), &b)
				if (err != nil) != tt.wantErr || (err != nil && !strings.Contains(err.Error(), tt.version)) {
					t.Fatalf("unmarshal error = %v, want version error = %v", err, tt.wantErr)
				}
			})
		}
	}
}

func TestBadgeUnmarshalRejects(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{
			name:    "unknown schemaVersion",
			raw:     `{"schemaVersion":"V3","payload":{"producer":{"event":{"attestations":{"serverCerts":[{"fingerprint":"x","type":"t"}]}}}}}`,
			wantErr: `unsupported badge schemaVersion "V3"`,
		},
		{
			name:    "V0 is not a badge layout",
			raw:     `{"schemaVersion":"V0","payload":{"producer":{"event":{"attestations":{}}}}}`,
			wantErr: `schemaVersion "V0"`,
		},
		{
			name:    "V1 with array DNS",
			raw:     `{"schemaVersion":"V1","payload":{"producer":{"event":{"attestations":{"dnsRecordsProvisioned":[1]}}}}}`,
			wantErr: "parse V1 attestations",
		},
		{
			name:    "V2 with map DNS",
			raw:     `{"schemaVersion":"V2","payload":{"producer":{"event":{"attestations":{"dnsRecordsProvisioned":{"a":"b"}}}}}}`,
			wantErr: "parse V2 attestations",
		},
		{
			name:    "not an object",
			raw:     `[]`,
			wantErr: "cannot unmarshal",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b Badge
			err := json.Unmarshal([]byte(tt.raw), &b)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q should contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestBadgeMarshalPreservesWireContent(t *testing.T) {
	for _, fixture := range []string{"badge-v1.json", "badge-v1-rotation.json", "badge-v2.json"} {
		t.Run(fixture, func(t *testing.T) {
			data, err := os.ReadFile("testdata/" + fixture)
			if err != nil {
				t.Fatal(err)
			}
			checkBadgeRoundTrip(t, data)
		})
	}
	for _, tt := range []struct {
		name string
		raw  string
	}{
		{"legacy version omitted", `{"status":"ACTIVE","payload":{"producer":{"signature":"producer","event":{
			"attestations":{"serverCert":{"fingerprint":"fp","type":"t"}}
		}}}}`},
		{"V2 unmodeled fields and timestamp spelling", `{"schemaVersion":"V2","signature":"log","payload":{"producer":{"signature":"producer","event":{
			"eventType":"AGENT_REVOKED","timestamp":"2026-05-01T00:00:00.000+00:00","revocationReasonCode":"OTHER"
		}}}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checkBadgeRoundTrip(t, []byte(tt.raw))
		})
	}
}

func checkBadgeRoundTrip(t *testing.T, data []byte) {
	t.Helper()
	var want bytes.Buffer
	if err := json.Compact(&want, data); err != nil {
		t.Fatal(err)
	}
	var b Badge
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	clear(data)
	first, err := b.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	clear(first)
	got, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Errorf("badge changed during round trip: got %s, want %s", got, want.Bytes())
	}
}

func TestBadgeMarshalRejectsModifiedSignedBadge(t *testing.T) {
	for _, tt := range []struct {
		name    string
		fixture string
		edit    func(*Badge)
	}{
		{"schema", "badge-v1.json", func(b *Badge) { b.SchemaVersion = "V2" }},
		{"certificate", "badge-v1-rotation.json", func(b *Badge) {
			b.Payload.Producer.Event.Attestations.ServerCerts[0].Fingerprint = "edited"
		}},
		{"metadata", "badge-v2.json", func(b *Badge) {
			b.Payload.Producer.Event.Attestations.MetadataHashes["agent.json"] = "edited"
		}},
		{"proof", "badge-v1-rotation.json", func(b *Badge) { b.MerkleProof.Path[0] = "edited" }},
		{"signatures removed", "badge-v1-rotation.json", func(b *Badge) {
			b.Signature = nil
			b.Payload.Producer.Signature = ""
			b.MerkleProof = nil
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := loadBadgeFixture(t, "testdata/"+tt.fixture)
			tt.edit(b)
			if _, err := json.Marshal(b); err == nil || !strings.Contains(err.Error(), "modified") {
				t.Fatalf("marshal modified badge error = %v", err)
			}
		})
	}
}

func TestBadgeMarshalEmitsV2(t *testing.T) {
	for _, tt := range []struct {
		name string
		raw  string
	}{
		{"constructed", ""},
		{"edited unsigned after signed decode", `{"schemaVersion":"V1","payload":{"producer":{"event":{}}}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var b Badge
			if tt.raw != "" {
				b = *loadBadgeFixture(t, "testdata/badge-v1-rotation.json")
				if err := json.Unmarshal([]byte(tt.raw), &b); err != nil {
					t.Fatal(err)
				}
			}
			b.Payload.Producer.Event.Attestations.ServerCerts = []AttestedCert{{Fingerprint: "new"}}
			data, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			var out Badge
			if err := json.Unmarshal(data, &out); err != nil {
				t.Fatal(err)
			}
			if out.SchemaVersion != "V2" || out.ServerCertFingerprint() != "new" || out.Signature != nil || out.MerkleProof != nil {
				t.Fatalf("unexpected V2 encoding: %s", data)
			}
		})
	}
}

func TestBadgeFingerprintAccessors(t *testing.T) {
	tests := []struct {
		name      string
		certs     []AttestedCert
		wantFirst string
		wantAll   []string
	}{
		{name: "none", certs: nil, wantFirst: "", wantAll: nil},
		{name: "one", certs: []AttestedCert{{Fingerprint: "a"}}, wantFirst: "a", wantAll: []string{"a"}},
		{name: "two", certs: []AttestedCert{{Fingerprint: "a"}, {Fingerprint: "b"}}, wantFirst: "a", wantAll: []string{"a", "b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &Badge{}
			b.Payload.Producer.Event.Attestations.ServerCerts = tt.certs
			b.Payload.Producer.Event.Attestations.IdentityCerts = tt.certs
			if got := b.ServerCertFingerprint(); got != tt.wantFirst {
				t.Errorf("ServerCertFingerprint = %q, want %q", got, tt.wantFirst)
			}
			if got := b.IdentityCertFingerprint(); got != tt.wantFirst {
				t.Errorf("IdentityCertFingerprint = %q, want %q", got, tt.wantFirst)
			}
			if got := b.ServerCertFingerprints(); !equalStrings(got, tt.wantAll) {
				t.Errorf("ServerCertFingerprints = %v, want %v", got, tt.wantAll)
			}
			if got := b.IdentityCertFingerprints(); !equalStrings(got, tt.wantAll) {
				t.Errorf("IdentityCertFingerprints = %v, want %v", got, tt.wantAll)
			}
		})
	}
}

func TestAttestedCertValidAt(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		notAfter *time.Time
		want     bool
	}{
		{name: "no notAfter is valid", notAfter: nil, want: true},
		{name: "future notAfter is valid", notAfter: ptrTime(now.Add(time.Nanosecond)), want: true},
		{name: "past notAfter is invalid", notAfter: ptrTime(now.Add(-time.Nanosecond)), want: false},
		{name: "notAfter equal to now is valid", notAfter: ptrTime(now), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := AttestedCert{Fingerprint: "x", NotAfter: tt.notAfter}
			if got := c.ValidAt(now); got != tt.want {
				t.Errorf("ValidAt = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestDNSRecordAttestationDNSSECVerified proves the flag survives a round trip
// when set and stays off the wire when not, so a V2 encoding of a TXT record
// matches what the RA seals byte for byte.
func TestDNSRecordAttestationDNSSECVerified(t *testing.T) {
	tests := []struct {
		name       string
		rec        DNSRecordAttestation
		wantOnWire bool
	}{
		{
			name:       "TLSA verified under DNSSEC",
			rec:        DNSRecordAttestation{Name: "_443._tcp.agent.example.com", Data: "3 1 1 abcd", Type: "TLSA", DNSSECVerified: true},
			wantOnWire: true,
		},
		{
			name:       "TXT never carries the flag",
			rec:        DNSRecordAttestation{Name: "_ans.agent.example.com", Data: "v=ans1", Type: "TXT"},
			wantOnWire: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(tt.rec)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if got := bytes.Contains(data, []byte(`"dnssecVerified":true`)); got != tt.wantOnWire {
				t.Errorf("dnssecVerified on wire = %v, want %v: %s", got, tt.wantOnWire, data)
			}
			var out DNSRecordAttestation
			if err := json.Unmarshal(data, &out); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if out != tt.rec {
				t.Errorf("round trip = %+v, want %+v", out, tt.rec)
			}
		})
	}
}
