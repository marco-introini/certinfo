package certificate_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marco-introini/certinfo/pkg/certificate"
)

func TestMatchesHostname_Wildcard(t *testing.T) {
	cert, err := certificate.ParseCertificate(filepath.Join("..", "..", "test_certs", "wildcard", "wildcard.crt"))
	require.NoError(t, err)

	tests := []struct {
		hostname string
		expected bool
	}{
		{"www.test.local", true},
		{"WWW.Test.Local", true},
		{"www.test.local.", true},
		{"test.local", true},
		{"v1.api.test.local", true},
		{"a.b.test.local", false},
		{"deep.v1.api.test.local", false},
		{".test.local", false},
		{"test.local.evil.com", false},
		{"eviltest.local", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.hostname, func(t *testing.T) {
			assert.Equal(t, tt.expected, cert.MatchesHostname(tt.hostname))
		})
	}
}

func TestMatchesHostname_SANAndIP(t *testing.T) {
	cert, err := certificate.ParseCertificate(filepath.Join("..", "..", "test_certs", "san-types", "san-rsa.crt"))
	require.NoError(t, err)

	tests := []struct {
		hostname string
		expected bool
	}{
		{"localhost", true},
		{"test.local", true},
		{"127.0.0.1", true},
		{"::1", true},
		{"10.0.0.1", false},
		{"other.local", false},
	}

	for _, tt := range tests {
		t.Run(tt.hostname, func(t *testing.T) {
			assert.Equal(t, tt.expected, cert.MatchesHostname(tt.hostname))
		})
	}
}

func TestMatchesHostname_CommonNameFallbackOnlyWithoutSAN(t *testing.T) {
	noSAN, err := certificate.ParseCertificate(filepath.Join("..", "..", "test_certs", "selfsigned", "rsa-selfsigned.crt"))
	require.NoError(t, err)
	require.Empty(t, noSAN.SANs)
	assert.True(t, noSAN.MatchesHostname(noSAN.CommonName), "CN must be used when the certificate has no SAN")

	withSAN, err := certificate.ParseCertificate(filepath.Join("..", "..", "test_certs", "wildcard", "wildcard.crt"))
	require.NoError(t, err)
	require.NotEmpty(t, withSAN.SANs)
	withSAN.CommonName = "legacy.example.com"
	assert.False(t, withSAN.MatchesHostname("legacy.example.com"), "CN must be ignored when SANs are present")
}
