package gui

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marco-introini/certinfo/pkg/certificate"
)

func TestCertificateDetailRows(t *testing.T) {
	cert := &certificate.CertificateInfo{
		Filename:           "/certs/server.pem",
		Encoding:           "PEM",
		CommonName:         "example.com",
		Subject:            "CN=example.com,O=Example",
		Issuer:             "Example CA",
		NotBefore:          time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
		NotAfter:           time.Now().Add(90 * 24 * time.Hour),
		Algorithm:          "SHA256-RSA",
		KeyType:            "RSA",
		Bits:               2048,
		SerialNumber:       "12345",
		SANs:               []string{"example.com", "www.example.com"},
		KeyUsageStrings:    []string{"Digital Signature"},
		ExtKeyUsageStrings: []string{"Server Authentication"},
		IsQuantumSafe:      false,
	}

	rows := certificateDetailRows(cert)
	require.Len(t, rows, len(detailFieldNames))
	values := make(map[string]string, len(rows))
	for _, row := range rows {
		values[row.name] = row.value
	}

	assert.Equal(t, "/certs/server.pem", values["File"])
	assert.Equal(t, "2026-01-02 03:04:05 UTC", values["Valid From"])
	assert.Equal(t, "RSA (2048 bits)", values["Public Key"])
	assert.Equal(t, "example.com\nwww.example.com", values["Subject Alternative Names"])
	assert.Equal(t, "VALID", values["Status"])
	assert.Equal(t, "No", values["Quantum Safe"])
	assert.Equal(t, emptyDetailValue, values["PQC Types"])
	assert.Equal(t, emptyDetailValue, values["Weak Reasons"])
}

func TestCertificateDetailRowsEmptyValues(t *testing.T) {
	rows := certificateDetailRows(&certificate.CertificateInfo{})
	values := make(map[string]string, len(rows))
	for _, row := range rows {
		values[row.name] = row.value
	}

	assert.Equal(t, emptyDetailValue, values["File"])
	assert.Equal(t, emptyDetailValue, values["Valid From"])
	assert.Equal(t, emptyDetailValue, values["Public Key"])
	assert.Equal(t, "No", values["Certificate Authority"])
	assert.Equal(t, "No", values["Weak"])
}
