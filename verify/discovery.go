package verify

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/agentnameservice/ans-sdk-go/models"
	"github.com/miekg/dns"
)

// DiscoveryProfileType identifies which DNS-AID discovery profile a record came from.
type DiscoveryProfileType int

type discoveryLookupFunc func(ctx context.Context, fqdn models.Fqdn) ([]DiscoveryRecord, error)

// DiscoveryRecord is a resolved discovery endpoint from one of the DNS-AID
// profiles. Type reports which profile it came from; the matching SVCB or TXT
// field holds the profile-specific data.
type DiscoveryRecord struct {
	Type DiscoveryProfileType
	SVCB *SvcbDiscoveryRecord
	TXT  *TxtDiscoveryRecord
}

// SvcbDiscoveryRecord is a parsed ANS_DNSAID SVCB discovery endpoint. Optional
// fields are nil when the corresponding SvcParam is absent. A TargetName of "."
// means the owner (queried) name itself (RFC 9460 §2.5.2).
type SvcbDiscoveryRecord struct {
	Priority       uint16
	TargetName     string
	ProtocolToken  string
	Port           *uint16
	MetadataURL    *string
	MetadataSHA256 *[32]byte
	WellKnown      *string
}

// TxtDiscoveryRecord is a parsed ANS_TXT (_ans) discovery endpoint. Version and
// Mode are nil when absent.
type TxtDiscoveryRecord struct {
	FormatVersion string
	Version       *models.Version
	ProtocolToken string
	Mode          *string
	URL           string
}

// DiscoveryLookupResult is the outcome of a discovery lookup. Found is false
// when no usable records were published under either profile.
type DiscoveryLookupResult struct {
	Found   bool
	Records []DiscoveryRecord
}

// DiscoveryResolver resolves an agent's DNS-AID discovery records.
type DiscoveryResolver interface {
	// LookupDiscovery resolves an agent's discovery records (ANS_DNSAID SVCB,
	// falling back to ANS_TXT), returning them without establishing verification.
	LookupDiscovery(ctx context.Context, fqdn models.Fqdn) (DiscoveryLookupResult, error)
}

const (
	// DiscoveryProfileSVCB indicates the record came from the ANS_DNSAID SVCB profile.
	DiscoveryProfileSVCB DiscoveryProfileType = iota
	// DiscoveryProfileTXT indicates the record came from the ANS_TXT profile.
	DiscoveryProfileTXT
)

// Registry profile identifiers reported by DiscoveryRecord.Profile.
const (
	profileDNSAID = "ANS_DNSAID"
	profileTXT    = "ANS_TXT"
)

const (
	svcbKeyCap       dns.SVCBKey = 65400 // cap: metadata URL
	svcbKeyCapSHA256 dns.SVCBKey = 65401 // cap-sha256: digest of metadata doc
	svcbKeyBAP       dns.SVCBKey = 65402 // bap: authoritative agent-protocol token
	svcbKeyWellKnown dns.SVCBKey = 65409 // well-known: RFC 8615 suffix
)

// Profile returns the registry profile identifier the record came from
// ("ANS_DNSAID" or "ANS_TXT"), or "" if the type is unset.
func (d *DiscoveryRecord) Profile() string {
	switch d.Type {
	case DiscoveryProfileSVCB:
		return profileDNSAID
	case DiscoveryProfileTXT:
		return profileTXT
	}
	return ""
}

// ProtocolToken returns the agent-protocol token of the underlying record, or
// "" if no payload is set.
func (d *DiscoveryRecord) ProtocolToken() string {
	switch d.Type {
	case DiscoveryProfileSVCB:
		if d.SVCB != nil {
			return d.SVCB.ProtocolToken
		}
	case DiscoveryProfileTXT:
		if d.TXT != nil {
			return d.TXT.ProtocolToken
		}
	}
	return ""
}

func parseCapSHA256(raw []byte) *[32]byte {
	decoded, err := base64.RawURLEncoding.DecodeString(string(raw))
	if err != nil || len(decoded) != 32 {
		return nil
	}
	var d [32]byte
	copy(d[:], decoded)
	return &d
}

func parseCapURL(raw []byte) *string {
	if len(raw) == 0 {
		return nil
	}
	if !utf8.Valid(raw) {
		return nil
	}
	s := string(raw)
	if _, err := url.Parse(s); err != nil {
		return nil
	}
	return &s
}

// svcbParams holds the DNS-AID fields extracted from an SVCB record's SvcParams.
type svcbParams struct {
	alpnToken      string
	bapToken       string
	port           *uint16
	metadataURL    *string
	metadataSHA256 *[32]byte
	wellKnown      *string
}

// protocolToken resolves the agent-protocol token: bap is authoritative, alpn
// is the fallback carrier.
func (p *svcbParams) protocolToken() string {
	if p.bapToken != "" {
		return p.bapToken
	}
	return p.alpnToken
}

// extractSvcbParams reads the SvcParams this profile understands. Unknown keys
// and malformed optional values are ignored; RFC 9460 forbids duplicate keys,
// which the wire decoder already rejects.
func extractSvcbParams(values []dns.SVCBKeyValue) svcbParams {
	var p svcbParams
	for _, kv := range values {
		switch v := kv.(type) {
		case *dns.SVCBAlpn:
			if len(v.Alpn) > 0 {
				p.alpnToken = v.Alpn[0]
			}
		case *dns.SVCBPort:
			port := v.Port
			p.port = &port
		case *dns.SVCBLocal:
			p.setLocalParam(v.KeyCode, v.Data)
		}
	}
	return p
}

// setLocalParam applies one DNS-AID private-use SvcParam (cap, cap-sha256, bap,
// well-known); any other private-use key is ignored.
//
//nolint:exhaustive // only the four DNS-AID private-use keys are handled; others are intentionally ignored.
func (p *svcbParams) setLocalParam(key dns.SVCBKey, data []byte) {
	switch key {
	case svcbKeyBAP:
		p.bapToken = nonEmptyUTF8(data)
	case svcbKeyCap:
		p.metadataURL = parseCapURL(data)
	case svcbKeyCapSHA256:
		p.metadataSHA256 = parseCapSHA256(data)
	case svcbKeyWellKnown:
		if s := nonEmptyUTF8(data); s != "" {
			p.wellKnown = &s
		}
	}
}

// parseSvcbRecord parses one ServiceMode SVCB RR into a SvcbDiscoveryRecord.
// It errors on an AliasMode record (priority 0) or one with no protocol token
// (neither bap nor alpn). Malformed optional params are dropped.
func parseSvcbRecord(svcb *dns.SVCB) (*SvcbDiscoveryRecord, error) {
	if svcb.Priority == 0 {
		return nil, errors.New("AliasMode SVCB record (priority 0) is not an ANS discovery record")
	}

	params := extractSvcbParams(svcb.Value)

	protocolToken := params.protocolToken()
	if protocolToken == "" {
		return nil, errors.New("SVCB discovery record has no protocol token (bap or alpn)")
	}

	return &SvcbDiscoveryRecord{
		Priority:       svcb.Priority,
		TargetName:     svcb.Target,
		ProtocolToken:  protocolToken,
		Port:           params.port,
		MetadataURL:    params.metadataURL,
		MetadataSHA256: params.metadataSHA256,
		WellKnown:      params.wellKnown,
	}, nil
}

// collectSvcbDiscovery applies RFC 9460 §2.4.1 RRset semantics: an AliasMode
// row (priority 0) anywhere in the set voids the whole set; otherwise each
// usable ServiceMode row is parsed and malformed rows are skipped.
func collectSvcbDiscovery(rows []*dns.SVCB) []*SvcbDiscoveryRecord {
	for _, row := range rows {
		if row.Priority == 0 {
			return nil
		}
	}

	var out []*SvcbDiscoveryRecord
	for _, row := range rows {
		rec, err := parseSvcbRecord(row)
		if err != nil {
			continue
		}
		out = append(out, rec)
	}
	return out
}

// parseTxtRecord parses an _ans TXT discovery record. Fields are
// ";"-separated key=value pairs, tolerant of surrounding spaces. v, p, and url
// are required; version (parsed leniently) and mode are optional.
func parseTxtRecord(txt string) (*TxtDiscoveryRecord, error) {
	var (
		formatVersion, protocolToken, rawURL, mode, versionStr string
	)

	for _, part := range strings.Split(txt, ";") {
		part = strings.TrimSpace(part)
		switch {
		case strings.HasPrefix(part, "v="):
			formatVersion, _ = strings.CutPrefix(part, "v=")
		case strings.HasPrefix(part, "version="):
			versionStr, _ = strings.CutPrefix(part, "version=")
		case strings.HasPrefix(part, "p="):
			protocolToken, _ = strings.CutPrefix(part, "p=")
		case strings.HasPrefix(part, "mode="):
			mode, _ = strings.CutPrefix(part, "mode=")
		case strings.HasPrefix(part, "url="):
			rawURL, _ = strings.CutPrefix(part, "url=")
		}
	}

	if formatVersion == "" || protocolToken == "" || rawURL == "" {
		return nil, errors.New("_ans TXT discovery record missing a required field (v, p, url)")
	}
	if _, err := url.Parse(rawURL); err != nil {
		return nil, fmt.Errorf("_ans TXT discovery record has an invalid url: %w", err)
	}

	rec := &TxtDiscoveryRecord{
		FormatVersion: formatVersion,
		ProtocolToken: protocolToken,
		URL:           rawURL,
	}
	if mode != "" {
		rec.Mode = &mode
	}
	if versionStr != "" {
		if v, err := models.ParseVersion(versionStr); err == nil {
			rec.Version = &v
		}
	}
	return rec, nil
}

func resolveDiscovery(ctx context.Context, fqdn models.Fqdn, svcb, txt discoveryLookupFunc) (DiscoveryLookupResult, error) {
	svcbRecords, err := svcb(ctx, fqdn)
	if err != nil {
		return DiscoveryLookupResult{}, err
	}

	if len(svcbRecords) > 0 {
		return DiscoveryLookupResult{Found: true, Records: svcbRecords}, nil
	}

	txtRecords, err := txt(ctx, fqdn)
	if err != nil {
		return DiscoveryLookupResult{}, err
	}

	if len(txtRecords) > 0 {
		return DiscoveryLookupResult{Found: true, Records: txtRecords}, nil
	}

	return DiscoveryLookupResult{Found: false}, nil
}

// nonEmptyUTF8 returns the string form of raw when it is valid, non-empty
// UTF-8; otherwise "".
func nonEmptyUTF8(raw []byte) string {
	if len(raw) == 0 || !utf8.Valid(raw) {
		return ""
	}
	return string(raw)
}
