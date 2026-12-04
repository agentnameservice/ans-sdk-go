package verify

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/miekg/dns"
)

func TestDiscoveryRecord_ProtocolToken(t *testing.T) {
	svcb := &SvcbDiscoveryRecord{ProtocolToken: "mcp"}
	txt := &TxtDiscoveryRecord{ProtocolToken: "a2a"}

	tests := []struct {
		name   string
		record DiscoveryRecord
		want   string
	}{
		{
			name:   "svcb returns its protocol token",
			record: DiscoveryRecord{Type: DiscoveryProfileSVCB, SVCB: svcb},
			want:   "mcp",
		},
		{
			name:   "txt returns its protocol token",
			record: DiscoveryRecord{Type: DiscoveryProfileTXT, TXT: txt},
			want:   "a2a",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.record.ProtocolToken()
			if got != tt.want {
				t.Errorf("ProtocolToken() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDiscoveryRecord_Profile(t *testing.T) {
	tests := []struct {
		name   string
		record DiscoveryRecord
		want   string
	}{
		{
			name:   "svcb record reports the ANS_DNSAID profile",
			record: DiscoveryRecord{Type: DiscoveryProfileSVCB},
			want:   "ANS_DNSAID",
		},
		{
			name:   "txt record reports the ANS_TXT profile",
			record: DiscoveryRecord{Type: DiscoveryProfileTXT},
			want:   "ANS_TXT",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.record.Profile()
			if got != tt.want {
				t.Errorf("Profile() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseCapSHA256(t *testing.T) {
	validDigest := sha256.Sum256([]byte("hello"))
	validInput := base64.RawURLEncoding.EncodeToString(validDigest[:])

	tests := []struct {
		name  string
		input string    // the raw value we feed (as []byte)
		want  *[32]byte // expected result: nil for malformed, the digest for valid
	}{
		{
			name:  "valid base64url 32-byte digest",
			input: validInput,
			want:  &validDigest,
		},
		{
			name:  "wrong length decodes but is not 32 bytes",
			input: base64.RawURLEncoding.EncodeToString([]byte("too short")),
			want:  nil,
		},
		{
			name:  "not valid base64url",
			input: "!!!not base64!!!",
			want:  nil,
		},
		{
			name:  "empty input",
			input: "",
			want:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseCapSHA256([]byte(tt.input))
			// compare got vs tt.want, handling the nil cases
			switch {
			case tt.want == nil && got != nil:
				t.Errorf("parseCapSHA256() = %x, want nil", *got)
			case tt.want != nil && got == nil:
				t.Errorf("parseCapSHA256() = nil, want %x", *tt.want)
			case tt.want != nil && got != nil && *got != *tt.want:
				t.Errorf("parseCapSHA256() = %x, want %x", *got, *tt.want)
			}
		})
	}
}

func TestParseCapURL(t *testing.T) {
	validURL := "https://example.com/login"

	tests := []struct {
		name  string
		input []byte
		want  *string // nil for malformed/absent, the URL for valid
	}{
		{
			name:  "valid https url",
			input: []byte(validURL),
			want:  &validURL,
		},
		{
			name:  "invalid url (bad percent-escape)",
			input: []byte("http://zz%"),
			want:  nil,
		},
		{
			name:  "invalid utf-8 bytes",
			input: []byte{0xff, 0xfe},
			want:  nil,
		},
		{
			name:  "empty value is treated as absent",
			input: []byte(""),
			want:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseCapURL(tt.input)
			switch {
			case tt.want == nil && got != nil:
				t.Errorf("parseCapURL() = %q, want nil", *got)
			case tt.want != nil && got == nil:
				t.Errorf("parseCapURL() = nil, want %q", *tt.want)
			case tt.want != nil && got != nil && *got != *tt.want:
				t.Errorf("parseCapURL() = %q, want %q", *got, *tt.want)
			}
		})
	}
}

func TestParseSvcbRecord(t *testing.T) {
	tests := []struct {
		name    string
		svcb    *dns.SVCB
		wantErr bool                                   // true = we expect a fatal error (and a nil record)
		check   func(*testing.T, *SvcbDiscoveryRecord) // asserts on the record in the success cases; nil for error cases
	}{
		{
			name: "valid record with bap and port",
			svcb: &dns.SVCB{
				Priority: 1,
				Target:   ".",
				Value: []dns.SVCBKeyValue{
					&dns.SVCBLocal{KeyCode: svcbKeyBAP, Data: []byte("mcp")},
					&dns.SVCBPort{Port: 443},
				},
			},
			wantErr: false,
			check: func(t *testing.T, got *SvcbDiscoveryRecord) {
				if got.ProtocolToken != "mcp" {
					t.Errorf("ProtocolToken = %q, want %q", got.ProtocolToken, "mcp")
				}
				if got.Port == nil || *got.Port != 443 {
					t.Errorf("Port = %v, want 443", got.Port)
				}
			},
		},
		{
			name:    "AliasMode (priority 0) is rejected",
			svcb:    &dns.SVCB{Priority: 0},
			wantErr: true,
		},
		{
			name: "bap absent falls back to alpn",
			svcb: &dns.SVCB{
				Priority: 1,
				Target:   ".",
				Value: []dns.SVCBKeyValue{
					&dns.SVCBAlpn{Alpn: []string{"h2"}},
				},
			},
			wantErr: false,
			check: func(t *testing.T, got *SvcbDiscoveryRecord) {
				if got.ProtocolToken != "h2" {
					t.Errorf("ProtocolToken = %q, want %q (alpn fallback)", got.ProtocolToken, "h2")
				}
			},
		},
		{
			name: "no protocol token is rejected",
			svcb: &dns.SVCB{
				Priority: 1,
				Target:   ".",
				Value: []dns.SVCBKeyValue{
					&dns.SVCBPort{Port: 443}, // a param, but no bap and no alpn
				},
			},
			wantErr: true,
		},
		{
			name: "malformed cap-sha256 is dropped, record survives",
			svcb: &dns.SVCB{
				Priority: 1,
				Target:   ".",
				Value: []dns.SVCBKeyValue{
					&dns.SVCBLocal{KeyCode: svcbKeyBAP, Data: []byte("mcp")},
					&dns.SVCBLocal{KeyCode: svcbKeyCapSHA256, Data: []byte("not-a-valid-digest")},
				},
			},
			wantErr: false,
			check: func(t *testing.T, got *SvcbDiscoveryRecord) {
				if got.MetadataSHA256 != nil {
					t.Errorf("MetadataSHA256 = %x, want nil (malformed should be dropped)", *got.MetadataSHA256)
				}
				if got.ProtocolToken != "mcp" {
					t.Errorf("ProtocolToken = %q, want %q", got.ProtocolToken, "mcp")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseSvcbRecord(tt.svcb)

			// error case
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseSvcbRecord() error = nil, want an error")
				}
				if got != nil {
					t.Errorf("parseSvcbRecord() record = %+v, want nil on error", got)
				}
				return
			}

			// success case
			if err != nil {
				t.Fatalf("parseSvcbRecord() unexpected error: %v", err)
			}
			if got == nil {
				t.Fatalf("parseSvcbRecord() record = nil, want a record")
			}
			if tt.check != nil {
				tt.check(t, got)
			}
		})
	}
}

func TestCollectSvcbDiscovery(t *testing.T) {
	valid := func(token string) *dns.SVCB {
		return &dns.SVCB{Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{
			&dns.SVCBLocal{KeyCode: svcbKeyBAP, Data: []byte(token)},
		}}
	}
	aliasMode := &dns.SVCB{Priority: 0}
	malformed := &dns.SVCB{Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{
		&dns.SVCBPort{Port: 443},
	}}

	tests := []struct {
		name    string
		rows    []*dns.SVCB
		wantLen int
	}{
		{
			name:    "aliasmode row voids the whole set",
			rows:    []*dns.SVCB{aliasMode, valid("mcp")},
			wantLen: 0,
		},
		{
			name:    "malformed rows skipped, valid kept",
			rows:    []*dns.SVCB{valid("mcp"), malformed},
			wantLen: 1,
		},
		{
			name:    "all valid rows kept",
			rows:    []*dns.SVCB{valid("mcp"), valid("a2a")},
			wantLen: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := collectSvcbDiscovery(tt.rows)
			if len(got) != tt.wantLen {
				t.Errorf("collectSvcbDiscovery() returned %d records, want %d", len(got), tt.wantLen)
			}
		})
	}
}

func TestParseTxtRecord(t *testing.T) {
	tests := []struct {
		name    string
		txt     string
		wantErr bool
		check   func(*testing.T, *TxtDiscoveryRecord)
	}{
		{
			name:    "full valid record with spaced separators",
			txt:     "v=ans1; version=v1.0.0; p=a2a; mode=direct; url=https://example.com",
			wantErr: false,
			check: func(t *testing.T, got *TxtDiscoveryRecord) {
				if got.FormatVersion != "ans1" {
					t.Errorf("FormatVersion = %q, want %q", got.FormatVersion, "ans1")
				}
				if got.ProtocolToken != "a2a" {
					t.Errorf("ProtocolToken = %q, want %q", got.ProtocolToken, "a2a")
				}
				if got.URL != "https://example.com" {
					t.Errorf("URL = %q, want %q", got.URL, "https://example.com")
				}
				if got.Mode == nil || *got.Mode != "direct" {
					t.Errorf("Mode = %v, want %q", got.Mode, "direct")
				}
				if got.Version == nil {
					t.Errorf("Version = nil, want a parsed v1.0.0")
				}
			},
		},
		{
			name:    "unspaced separators still parse",
			txt:     "v=ans1;p=a2a;url=https://example.com",
			wantErr: false,
			check: func(t *testing.T, got *TxtDiscoveryRecord) {
				if got.FormatVersion != "ans1" || got.ProtocolToken != "a2a" || got.URL != "https://example.com" {
					t.Errorf("got %+v, want v=ans1 p=a2a url=https://example.com", got)
				}
			},
		},
		{
			name:    "missing required url is rejected",
			txt:     "v=ans1;p=a2a",
			wantErr: true,
		},
		{
			name:    "missing required v is rejected",
			txt:     "p=a2a;url=https://example.com",
			wantErr: true,
		},
		{
			name:    "malformed version is dropped, record survives",
			txt:     "v=ans1;version=not-a-version;p=a2a;url=https://example.com",
			wantErr: false,
			check: func(t *testing.T, got *TxtDiscoveryRecord) {
				if got.Version != nil {
					t.Errorf("Version = %v, want nil (malformed version should be dropped)", got.Version)
				}
				if got.ProtocolToken != "a2a" {
					t.Errorf("ProtocolToken = %q, want %q", got.ProtocolToken, "a2a")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseTxtRecord(tt.txt)

			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseTxtRecord() error = nil, want an error")
				}
				if got != nil {
					t.Errorf("parseTxtRecord() record = %+v, want nil on error", got)
				}
				return
			}

			if err != nil {
				t.Fatalf("parseTxtRecord() unexpected error: %v", err)
			}
			if got == nil {
				t.Fatalf("parseTxtRecord() record = nil, want a record")
			}
			if tt.check != nil {
				tt.check(t, got)
			}
		})
	}
}
