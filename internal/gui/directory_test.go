package gui

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/marco-introini/certinfo/pkg/certificate"
)

func TestFilterSummaries(t *testing.T) {
	summaries := []certificate.CertificateSummary{
		{Filename: "server.pem", CommonName: "api.example.com", Issuer: "Example CA", Status: "valid"},
		{Filename: "expired.crt", CommonName: "old.example.com", Issuer: "Example CA", Status: "expired"},
		{Filename: "client.der", CommonName: "api.client", Issuer: "Client CA", Status: "expiring soon"},
	}

	tests := []struct {
		name      string
		query     string
		status    string
		filenames []string
	}{
		{name: "all", status: allStatuses, filenames: []string{"server.pem", "expired.crt", "client.der"}},
		{name: "empty status", filenames: []string{"server.pem", "expired.crt", "client.der"}},
		{name: "case insensitive common name", query: "API.EXAMPLE", status: allStatuses, filenames: []string{"server.pem"}},
		{name: "filename", query: ".der", status: allStatuses, filenames: []string{"client.der"}},
		{name: "issuer", query: "client ca", status: allStatuses, filenames: []string{"client.der"}},
		{name: "trimmed query", query: "  old.example  ", status: allStatuses, filenames: []string{"expired.crt"}},
		{name: "status", status: "Expired", filenames: []string{"expired.crt"}},
		{name: "query and status", query: "example", status: "Valid", filenames: []string{"server.pem"}},
		{name: "no matches", query: "missing", status: allStatuses, filenames: []string{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filtered := filterSummaries(summaries, tt.query, tt.status)
			filenames := make([]string, 0, len(filtered))
			for _, summary := range filtered {
				filenames = append(filenames, summary.Filename)
			}
			assert.Equal(t, tt.filenames, filenames)
		})
	}
}
