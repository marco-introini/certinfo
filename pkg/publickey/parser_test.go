package publickey_test

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marco-introini/certinfo/pkg/publickey"
)

func testCertPath(relPath string) string {
	return filepath.Join("..", "..", "test_certs", relPath)
}

func loadCertificate(t *testing.T, relPath string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(testCertPath(relPath))
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}

func TestParsePublicKey_Success(t *testing.T) {
	tests := []struct {
		certPath    string
		keyType     string
		algorithm   string
		bits        int
		curve       string
		quantumSafe bool
	}{
		{"traditional/rsa/server-rsa2048.crt", "RSA", "RSA", 2048, "", false},
		{"traditional/rsa/server-rsa4096.crt", "RSA", "RSA", 4096, "", false},
		{"traditional/ecdsa/server-ecdsa-p256.crt", "ECDSA", "ECDSA", 256, "P-256", false},
		{"traditional/ecdsa/server-ecdsa-p521.crt", "ECDSA", "ECDSA", 521, "P-521", false},
		{"traditional/ecdsa/server-ed25519.crt", "Ed25519", "EdDSA", 256, "", false},
		{"traditional/ecdsa/server-ed448.crt", "Ed448", "EdDSA", 448, "", false},
		{"postquantum/standalone/ca-mldsa65.crt", "ML-DSA", "ML-DSA-65", 0, "", true},
		{"postquantum/standalone/ca-slhdsa-sha2-128s.crt", "SLH-DSA", "SLH-DSA-SHA2-128S", 0, "", true},
	}

	for _, tt := range tests {
		spki := loadCertificate(t, tt.certPath).RawSubjectPublicKeyInfo
		encodings := map[string][]byte{
			"PEM": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}),
			"DER": spki,
		}
		for encoding, data := range encodings {
			t.Run(tt.certPath+"/"+encoding, func(t *testing.T) {
				key, err := publickey.ParsePublicKeyFromBytes(data, "key.pub")
				require.NoError(t, err)
				assert.Equal(t, encoding, key.Encoding)
				assert.Equal(t, tt.keyType, key.KeyType)
				assert.Equal(t, tt.algorithm, key.Algorithm)
				assert.Equal(t, tt.bits, key.Bits)
				assert.Equal(t, tt.curve, key.Curve)
				assert.Equal(t, tt.quantumSafe, key.IsQuantumSafe)
				assert.False(t, key.IsWeak, "unexpected weakness: %v", key.WeakReasons)
			})
		}
	}
}

func TestParsePublicKey_RSAPKCS1(t *testing.T) {
	rsaKey, ok := loadCertificate(t, "traditional/rsa/server-rsa2048.crt").PublicKey.(*rsa.PublicKey)
	require.True(t, ok)
	pkcs1 := x509.MarshalPKCS1PublicKey(rsaKey)

	tests := []struct {
		name string
		data []byte
	}{
		{"PEM RSA PUBLIC KEY", pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: pkcs1})},
		{"DER", pkcs1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := publickey.ParsePublicKeyFromBytes(tt.data, "key.pub")
			require.NoError(t, err)
			assert.Equal(t, "RSA", key.KeyType)
			assert.Equal(t, 2048, key.Bits)
		})
	}
}

func TestParsePublicKey_InvalidInput(t *testing.T) {
	certPEM, err := os.ReadFile(testCertPath("chain/server.crt"))
	require.NoError(t, err)

	tests := []struct {
		name        string
		data        []byte
		errContains string
	}{
		{"certificate instead of public key", certPEM, "no public key found"},
		{"plain text", []byte("not a public key"), "failed to parse public key"},
		{"empty", []byte{}, "failed to parse public key"},
		{"garbage PEM block", []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), "failed to parse public key"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := publickey.ParsePublicKeyFromBytes(tt.data, "key.pub")
			assert.Nil(t, key)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errContains)
			assert.NotContains(t, err.Error(), "use ParsePKIXPublicKey instead", "the PKCS#1 fallback error must not hide the real one")
		})
	}
}

func TestParsePublicKey_FileNotFound(t *testing.T) {
	_, err := publickey.ParsePublicKey(filepath.Join(t.TempDir(), "missing.pub"))
	assert.Error(t, err)
}
