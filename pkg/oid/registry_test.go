package oid_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/marco-introini/certinfo/pkg/oid"
)

// Expected post-quantum values were checked against keys generated with
// OpenSSL 4.1 (`openssl genpkey -algorithm <name>`).
func TestLookup(t *testing.T) {
	tests := []struct {
		oid         string
		name        string
		family      string
		bits        int
		quantumSafe bool
		found       bool
	}{
		{"1.3.101.110", "X25519", "ECDH", 256, false, true},
		{"1.3.101.111", "X448", "ECDH", 448, false, true},
		{"1.3.101.112", "Ed25519", "EdDSA", 256, false, true},
		{"1.3.101.113", "Ed448", "EdDSA", 448, false, true},
		{"2.16.840.1.101.3.4.3.17", "ML-DSA-44", "ML-DSA", 0, true, true},
		{"2.16.840.1.101.3.4.3.19", "ML-DSA-87", "ML-DSA", 0, true, true},
		{"2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128S", "SLH-DSA", 0, true, true},
		{"2.16.840.1.101.3.4.3.23", "SLH-DSA-SHA2-192F", "SLH-DSA", 0, true, true},
		{"2.16.840.1.101.3.4.3.25", "SLH-DSA-SHA2-256F", "SLH-DSA", 0, true, true},
		{"2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128S", "SLH-DSA", 0, true, true},
		{"2.16.840.1.101.3.4.3.29", "SLH-DSA-SHAKE-192F", "SLH-DSA", 0, true, true},
		{"2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256S", "SLH-DSA", 0, true, true},
		{"2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256F", "SLH-DSA", 0, true, true},
		{"2.16.840.1.101.3.4.4.1", "ML-KEM-512", "ML-KEM", 0, true, true},
		{"2.16.840.1.101.3.4.4.3", "ML-KEM-1024", "ML-KEM", 0, true, true},
		{"1.2.840.113549.1.1.1", "", "", 0, false, false},
		{"", "", "", 0, false, false},
	}

	for _, tt := range tests {
		t.Run(tt.oid, func(t *testing.T) {
			alg, ok := oid.Lookup(tt.oid)
			assert.Equal(t, tt.found, ok)
			assert.Equal(t, tt.name, alg.Name)
			assert.Equal(t, tt.family, alg.Family)
			assert.Equal(t, tt.bits, alg.Bits)
			assert.Equal(t, tt.quantumSafe, alg.QuantumSafe)
		})
	}
}

func TestLookupInText(t *testing.T) {
	tests := []struct {
		name     string
		text     string
		expected string
		found    bool
	}{
		{"error message", "x509: PKCS#8 wrapping contained private key with unknown algorithm: 2.16.840.1.101.3.4.3.17", "ML-DSA-44", true},
		{"KEM", "unknown oid 2.16.840.1.101.3.4.4.2 found", "ML-KEM-768", true},
		{"classical", "unknown algorithm 1.3.101.113", "Ed448", true},
		{"longer OID is not a prefix match", "oid 2.16.840.1.101.3.4.3.170", "", false},
		{"no OID", "plain RSA key", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alg, ok := oid.LookupInText(tt.text)
			assert.Equal(t, tt.found, ok)
			assert.Equal(t, tt.expected, alg.Name)
		})
	}
}
