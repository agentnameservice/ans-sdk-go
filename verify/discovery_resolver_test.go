package verify

import (
	"errors"
	"testing"

	"github.com/miekg/dns"
)

func TestClassifyDNSResponse(t *testing.T) {
	// a sample answer RR to use in the "success with answers" case
	sampleRR := &dns.SVCB{
		Hdr:      dns.RR_Header{Name: "agent.example.com.", Rrtype: dns.TypeSVCB},
		Priority: 1,
		Target:   ".",
	}

	// helper to build a response with a given rcode and optional answers
	msg := func(rcode int, answers ...dns.RR) *dns.Msg {
		m := new(dns.Msg)
		m.Rcode = rcode
		m.Answer = answers
		return m
	}

	tests := []struct {
		name    string
		resp    *dns.Msg
		err     error
		wantErr bool
		wantLen int // number of answer RRs returned (0 for not-found/error)
	}{
		{
			name:    "transport error propagates",
			resp:    nil,
			err:     errors.New("dial failed"),
			wantErr: true,
			wantLen: 0,
		},
		{
			name:    "NXDOMAIN is not found",
			resp:    msg(dns.RcodeNameError),
			wantErr: false,
			wantLen: 0,
		},
		{
			name:    "success with empty answer is not found",
			resp:    msg(dns.RcodeSuccess),
			wantErr: false,
			wantLen: 0,
		},
		{
			name:    "REFUSED propagates as error",
			resp:    msg(dns.RcodeRefused),
			wantErr: true,
			wantLen: 0,
		},
		{
			name:    "SERVFAIL propagates as error",
			resp:    msg(dns.RcodeServerFailure),
			wantErr: true,
			wantLen: 0,
		},
		{
			name:    "success with answers returns them",
			resp:    msg(dns.RcodeSuccess, sampleRR),
			wantErr: false,
			wantLen: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := classifyDNSResponse(tt.resp, tt.err, "agent.example.com")

			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr = %v", err, tt.wantErr)
			}
			if len(got) != tt.wantLen {
				t.Errorf("got %d answer RRs, want %d", len(got), tt.wantLen)
			}
		})
	}
}
