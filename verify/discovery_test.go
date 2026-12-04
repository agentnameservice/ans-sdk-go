package verify

import "testing"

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
