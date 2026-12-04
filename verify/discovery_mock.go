package verify

import (
	"context"
	"strings"

	"github.com/agentnameservice/ans-sdk-go/models"
)

type MockDiscoveryResolver struct {
	results map[string]DiscoveryLookupResult
	errors  map[string]error
}

var _ DiscoveryResolver = (*MockDiscoveryResolver)(nil)

func NewMockDiscoveryResolver() *MockDiscoveryResolver {
	return &MockDiscoveryResolver{
		results: make(map[string]DiscoveryLookupResult),
		errors:  make(map[string]error),
	}
}

func (m *MockDiscoveryResolver) WithDiscovery(fqdn string, result DiscoveryLookupResult) *MockDiscoveryResolver {
	m.results[strings.ToLower(fqdn)] = result
	return m
}

func (m *MockDiscoveryResolver) WithError(fqdn string, err error) *MockDiscoveryResolver {
	m.errors[strings.ToLower(fqdn)] = err
	return m
}

func (m *MockDiscoveryResolver) LookupDiscovery(ctx context.Context, fqdn models.Fqdn) (DiscoveryLookupResult, error) {
	key := strings.ToLower(fqdn.String())
	if err, ok := m.errors[key]; ok {
		return DiscoveryLookupResult{}, err
	}

	if result, ok := m.results[key]; ok {
		return result, nil
	}

	return DiscoveryLookupResult{Found: false}, nil
}
