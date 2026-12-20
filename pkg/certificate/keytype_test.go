package certificate_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marco-introini/certinfo/pkg/certificate"
)

func TestParseCertificate_KeyTypeAndAlgorithm(t *testing.T) {
	tests := []struct {
		certPath    string
		keyType     string
		bits        int
		algorithm   string
		quantumSafe bool
	}{
		{"traditional/rsa/server-rsa2048.crt", "RSA", 2048, "SHA256-RSA", false},
		{"traditional/ecdsa/server-ecdsa-p256.crt", "ECDSA", 256, "ECDSA-SHA256", false},
		{"traditional/ecdsa/server-ecdsa-p384.crt", "ECDSA", 384, "", false},
		{"traditional/ecdsa/server-ecdsa-p521.crt", "ECDSA", 521, "", false},
		{"traditional/ecdsa/server-ed25519.crt", "Ed25519", 256, "Ed25519", false},
		{"traditional/ecdsa/ca-ed25519.crt", "Ed25519", 256, "Ed25519", false},
		{"traditional/ecdsa/server-ed448.crt", "Ed448", 448, "Ed448", false},
		{"traditional/ecdsa/ca-ed448.crt", "Ed448", 448, "Ed448", false},
		{"postquantum/standalone/ca-mldsa65.crt", "ML-DSA", 0, "ML-DSA-65", true},
		{"postquantum/standalone/ca-slhdsa-sha2-128s.crt", "SLH-DSA", 0, "SLH-DSA-SHA2-128S", true},
		{"postquantum/standalone/ca-slhdsa-shake-256f.crt", "SLH-DSA", 0, "SLH-DSA-SHAKE-256F", true},
	}

	for _, tt := range tests {
		t.Run(tt.certPath, func(t *testing.T) {
			cert, err := certificate.ParseCertificate(filepath.Join("..", "..", "test_certs", tt.certPath))
			require.NoError(t, err)
			assert.Equal(t, tt.keyType, cert.KeyType)
			assert.Equal(t, tt.bits, cert.Bits)
			if tt.algorithm != "" {
				assert.Equal(t, tt.algorithm, cert.Algorithm)
			}
			assert.Equal(t, tt.quantumSafe, cert.IsQuantumSafe)
			assert.False(t, cert.IsWeak, "unexpected weakness: %v", cert.WeakReasons)
		})
	}
}
