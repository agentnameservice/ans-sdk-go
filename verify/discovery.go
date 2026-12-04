package verify

import "github.com/agentnameservice/ans-sdk-go/models"

type DiscoveryProfileType int

const (
	//DiscoveryProfileSVCB indicates we use the SVCB records
	DiscoveryProfileSVCB DiscoveryProfileType = iota
	//DiscoveryProfileTXT indicates we use TXT records
	DiscoveryProfileTXT
)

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

func (d *DiscoveryRecord) Profile() string {
	switch d.Type {
	case DiscoveryProfileSVCB:
		return "ANS_DNSAID"
	case DiscoveryProfileTXT:
		return "ANS_TXT"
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
