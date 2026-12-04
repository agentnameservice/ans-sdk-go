package verify

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/agentnameservice/ans-sdk-go/models"
	"github.com/miekg/dns"
)

// StandardDiscoveryResolver performs DNS-AID discovery lookups (ANS_DNSAID
// SVCB and ANS_TXT) using miekg/dns.
type StandardDiscoveryResolver struct {
	server  string
	timeout time.Duration
}

var _ DiscoveryResolver = (*StandardDiscoveryResolver)(nil)

// DiscoveryResolverOption configures a StandardDiscoveryResolver.
type DiscoveryResolverOption func(*StandardDiscoveryResolver)

const (
	defaultDiscoveryServer  = "8.8.8.8:53"
	defaultDiscoveryTimeout = 5 * time.Second
)

// WithDiscoveryServer sets the DNS server address for SVCB/TXT lookups.
func WithDiscoveryServer(server string) DiscoveryResolverOption {
	return func(r *StandardDiscoveryResolver) {
		r.server = server
	}
}

// WithDiscoveryTimeout sets the timeout for SVCB/TXT DNS lookups.
func WithDiscoveryTimeout(timeout time.Duration) DiscoveryResolverOption {
	return func(r *StandardDiscoveryResolver) {
		r.timeout = timeout
	}
}

// systemDiscoveryServer returns the first nameserver from the system resolver
// configuration, falling back to defaultDiscoveryServer when it cannot be read
// (for example on platforms without /etc/resolv.conf).
func systemDiscoveryServer() string {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		return defaultDiscoveryServer
	}
	return net.JoinHostPort(cfg.Servers[0], cfg.Port)
}

// NewStandardDiscoveryResolver creates a StandardDiscoveryResolver with the given options.
func NewStandardDiscoveryResolver(opts ...DiscoveryResolverOption) *StandardDiscoveryResolver {
	r := &StandardDiscoveryResolver{
		server:  systemDiscoveryServer(),
		timeout: defaultDiscoveryTimeout,
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

func classifyDNSResponse(resp *dns.Msg, err error, fqdn string) ([]dns.RR, error) {
	// Transport failure: couldn't get an answer at all → propagate error
	if err != nil {
		return nil, &DNSError{Type: DNSErrorLookupFailed, Fqdn: fqdn, Reason: err.Error()}
	}

	// NXDOMAIN: the name genuinely doesn't exist → not found (fall back).
	if resp.Rcode == dns.RcodeNameError {
		return nil, nil
	}

	// Any other non-success rcode (SERVFAIL, REFUSED, ...) → we did NOT get a
	// trustworthy answer → propagate, so an outage is never masked as a
	// profile downgrade. (Must come BEFORE the empty-answer check, since a
	// REFUSED response also has an empty answer section.)
	if resp.Rcode != dns.RcodeSuccess {
		return nil, &DNSError{
			Type:   DNSErrorLookupFailed,
			Fqdn:   fqdn,
			Reason: dns.RcodeToString[resp.Rcode],
		}
	}

	if len(resp.Answer) == 0 {
		return nil, nil
	}

	return resp.Answer, nil
}

// LookupDiscovery resolves an agent's discovery records, probing the ANS_DNSAID
// SVCB profile first and falling back to ANS_TXT. Discovery returns records
// without establishing verification.
func (r *StandardDiscoveryResolver) LookupDiscovery(ctx context.Context, fqdn models.Fqdn) (DiscoveryLookupResult, error) {
	return resolveDiscovery(ctx, fqdn, r.lookupSVCB, r.lookupTXT)
}

// exchange sends a single-question query for name/qtype to the configured
// server, retrying over TCP if the UDP response is truncated.
func (r *StandardDiscoveryResolver) exchange(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype) // dns.Fqdn ensures a trailing dot
	msg.RecursionDesired = true

	client := &dns.Client{Timeout: r.timeout}
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < client.Timeout {
			client.Timeout = remaining
		}
	}

	resp, _, err := client.ExchangeContext(ctx, msg, r.server)
	if err == nil && resp != nil && resp.Truncated {
		client.Net = "tcp"
		resp, _, err = client.ExchangeContext(ctx, msg, r.server)
	}
	return resp, err
}

func (r *StandardDiscoveryResolver) lookupSVCB(ctx context.Context, fqdn models.Fqdn) ([]DiscoveryRecord, error) {
	resp, err := r.exchange(ctx, fqdn.String(), dns.TypeSVCB)
	// classifyDNSResponse handles the exchange error
	answers, err := classifyDNSResponse(resp, err, fqdn.String())
	if err != nil {
		return nil, err
	}

	var rows []*dns.SVCB
	for _, rr := range answers {
		if svcb, ok := rr.(*dns.SVCB); ok {
			rows = append(rows, svcb)
		}
	}

	var out []DiscoveryRecord
	for _, rec := range collectSvcbDiscovery(rows) {
		out = append(out, DiscoveryRecord{Type: DiscoveryProfileSVCB, SVCB: rec})
	}
	return out, nil
}

func (r *StandardDiscoveryResolver) lookupTXT(ctx context.Context, fqdn models.Fqdn) ([]DiscoveryRecord, error) {
	resp, err := r.exchange(ctx, fqdn.AnsTxtName(), dns.TypeTXT)
	// classifyDNSResponse handles the exchange error
	answers, err := classifyDNSResponse(resp, err, fqdn.AnsTxtName())
	if err != nil {
		return nil, err
	}

	var out []DiscoveryRecord
	for _, rr := range answers {
		txt, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		rec, err := parseTxtRecord(strings.Join(txt.Txt, ""))
		if err != nil {
			continue // skip malformed, keep valid siblings
		}
		out = append(out, DiscoveryRecord{Type: DiscoveryProfileTXT, TXT: rec})
	}
	return out, nil
}
