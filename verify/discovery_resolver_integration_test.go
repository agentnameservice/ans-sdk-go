package verify

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/agentnameservice/ans-sdk-go/models"
	"github.com/miekg/dns"
)

// startFakeDiscoveryDNS starts a local DNS server with the given handler and
// returns its address.
func startFakeDiscoveryDNS(t *testing.T, handler dns.Handler) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func TestStandardDiscoveryResolver_SVCBRefused_NoTXTFallback(t *testing.T) {
	var mu sync.Mutex
	var txtQueried bool

	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			switch q.Qtype {
			case dns.TypeSVCB:
				m.Rcode = dns.RcodeRefused // SVCB lookup is REFUSED
			case dns.TypeTXT:
				mu.Lock()
				txtQueried = true // record that a TXT query arrived
				mu.Unlock()
			}
		}
		_ = w.WriteMsg(m)
	})

	addr := startFakeDiscoveryDNS(t, mux)
	resolver := NewStandardDiscoveryResolver(
		WithDiscoveryServer(addr),
		WithDiscoveryTimeout(2*time.Second),
	)

	fqdn, _ := models.NewFqdn("agent.example.com")
	_, err := resolver.LookupDiscovery(context.Background(), fqdn)

	if err == nil {
		t.Fatal("expected an error for a REFUSED SVCB lookup, got nil")
	}
	mu.Lock()
	defer mu.Unlock()
	if txtQueried {
		t.Error("TXT query was made after a REFUSED SVCB lookup; error must not fall back")
	}
}

func TestStandardDiscoveryResolver_SVCBFound(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			if q.Qtype == dns.TypeSVCB {
				m.Answer = append(m.Answer, &dns.SVCB{
					Hdr:      dns.RR_Header{Name: q.Name, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 300},
					Priority: 1,
					Target:   ".",
					Value: []dns.SVCBKeyValue{
						&dns.SVCBLocal{KeyCode: svcbKeyBAP, Data: []byte("mcp")},
					},
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	addr := startFakeDiscoveryDNS(t, mux)
	resolver := NewStandardDiscoveryResolver(WithDiscoveryServer(addr), WithDiscoveryTimeout(2*time.Second))

	fqdn, _ := models.NewFqdn("agent.example.com")
	got, err := resolver.LookupDiscovery(context.Background(), fqdn)
	if err != nil {
		t.Fatalf("LookupDiscovery() error = %v", err)
	}
	if !got.Found || len(got.Records) != 1 {
		t.Fatalf("Found=%v, records=%d; want Found=true, 1 record", got.Found, len(got.Records))
	}
	if got.Records[0].Type != DiscoveryProfileSVCB {
		t.Errorf("record Type = %v, want SVCB", got.Records[0].Type)
	}
	if got.Records[0].ProtocolToken() != "mcp" {
		t.Errorf("ProtocolToken = %q, want mcp", got.Records[0].ProtocolToken())
	}
}

func TestStandardDiscoveryResolver_SVCBEmpty_FallsBackToTXT(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			switch q.Qtype {
			case dns.TypeSVCB:
				// success, empty answer → not found → fall back
			case dns.TypeTXT:
				m.Answer = append(m.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
					Txt: []string{"v=ans1;p=a2a;url=https://agent.example.com"},
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	addr := startFakeDiscoveryDNS(t, mux)
	resolver := NewStandardDiscoveryResolver(WithDiscoveryServer(addr), WithDiscoveryTimeout(2*time.Second))

	fqdn, _ := models.NewFqdn("agent.example.com")
	got, err := resolver.LookupDiscovery(context.Background(), fqdn)
	if err != nil {
		t.Fatalf("LookupDiscovery() error = %v", err)
	}
	if !got.Found || len(got.Records) != 1 {
		t.Fatalf("Found=%v, records=%d; want Found=true, 1 record", got.Found, len(got.Records))
	}
	if got.Records[0].Type != DiscoveryProfileTXT {
		t.Errorf("record Type = %v, want TXT", got.Records[0].Type)
	}
}
