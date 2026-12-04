package verify

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/agentnameservice/ans-sdk-go/models"
	"github.com/miekg/dns"
)

type DiscoveryProfileType int

type discoveryLookupFunc func(ctx context.Context, fqdn models.Fqdn) ([]DiscoveryRecord, error)

type DiscoveryRecord struct {
	Type DiscoveryProfileType
	SVCB *SvcbDiscoveryRecord
	TXT  *TxtDiscoveryRecord
}

type SvcbDiscoveryRecord struct {
	Priority       uint16
	TargetName     string
	ProtocolToken  string
	Port           *uint16
	MetadataURL    *string
	MetadataSHA256 *[32]byte
	WellKnown      *string
}

type TxtDiscoveryRecord struct {
	FormatVersion string
	Version       *models.Version
	ProtocolToken string
	Mode          *string
	URL           string
}

type DiscoveryLookupResult struct {
	Found   bool
	Records []DiscoveryRecord
}

type DiscoveryResolver interface {
	// LookupDiscovery resolves an agent's discovery records (ANS_DNSAID SVCB,
	// falling back to ANS_TXT), returning them without establishing verification.
	LookupDiscovery(ctx context.Context, fqdn models.Fqdn) (DiscoveryLookupResult, error)
}

const (
	//DiscoveryProfileSVCB indicates we use the SVCB records
	DiscoveryProfileSVCB DiscoveryProfileType = iota
	//DiscoveryProfileTXT indicates we use TXT records
	DiscoveryProfileTXT
)

const ANS_DNSAID = "ANS_DNSAID"
const ANS_TXT = "ANS_TXT"

const (
	svcbKeyCap       dns.SVCBKey = 65400 // cap: metadata URL
	svcbKeyCapSHA256 dns.SVCBKey = 65401 // cap-sha256: digest of metadata doc
	svcbKeyBAP       dns.SVCBKey = 65402 // bap: authoritative agent-protocol token
	svcbKeyWellKnown dns.SVCBKey = 65409 // well-known: RFC 8615 suffix
)

func (d *DiscoveryRecord) Profile() string {
	switch d.Type {
	case DiscoveryProfileSVCB:
		return ANS_DNSAID
	case DiscoveryProfileTXT:
		return ANS_TXT
	}
	return ""
}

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

// parseSvcbRecord parses one ServiceMode SVCB RR into a SvcbDiscoveryRecord.
// It errors on an AliasMode record (priority 0) or one with no protocol token
// (neither bap nor alpn). Malformed optional params are dropped.
func parseSvcbRecord(svcb *dns.SVCB) (*SvcbDiscoveryRecord, error) {
	if svcb.Priority == 0 {
		return nil, fmt.Errorf("AliasMode SVCB record (priority 0) is not an ANS discovery record")
	}

	var (
		alpnToken, bapToken string
		port                *uint16
		metadataURL         *string
		metadataSHA256      *[32]byte
		wellKnown           *string
	)

	for _, kv := range svcb.Value {
		switch kv.Key() {
		case dns.SVCB_ALPN:
			if alpn, ok := kv.(*dns.SVCBAlpn); ok && len(alpn.Alpn) > 0 {
				alpnToken = alpn.Alpn[0]
			}
		case dns.SVCB_PORT:
			if p, ok := kv.(*dns.SVCBPort); ok {
				v := p.Port
				port = &v
			}
		case svcbKeyBAP:
			if local, ok := kv.(*dns.SVCBLocal); ok {
				bapToken = nonEmptyUTF8(local.Data)
			}
		case svcbKeyCap:
			if local, ok := kv.(*dns.SVCBLocal); ok {
				metadataURL = parseCapURL(local.Data)
			}
		case svcbKeyCapSHA256:
			if local, ok := kv.(*dns.SVCBLocal); ok {
				metadataSHA256 = parseCapSHA256(local.Data)
			}
		case svcbKeyWellKnown:
			if local, ok := kv.(*dns.SVCBLocal); ok {
				if s := nonEmptyUTF8(local.Data); s != "" {
					wellKnown = &s
				}
			}
		}
	}

	protocolToken := bapToken
	if protocolToken == "" {
		protocolToken = alpnToken
	}
	if protocolToken == "" {
		return nil, fmt.Errorf("SVCB discovery record has no protocol token (bap or alpn)")
	}

	return &SvcbDiscoveryRecord{
		Priority:       svcb.Priority,
		TargetName:     svcb.Target,
		ProtocolToken:  protocolToken,
		Port:           port,
		MetadataURL:    metadataURL,
		MetadataSHA256: metadataSHA256,
		WellKnown:      wellKnown,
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
		return nil, fmt.Errorf("_ans TXT discovery record missing a required field (v, p, url)")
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
