package jks_test

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pavlo-v-chernykh/keystore-go/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marco-introini/certinfo/pkg/jks"
)

const (
	storePassword = "storepass"
	otherPassword = "otherpass"
)

func chainFile(name string) string {
	return filepath.Join("..", "..", "test_certs", "chain", name)
}

func readDER(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block, "no PEM block in %s", path)
	return block.Bytes
}

// writeKeyStore builds a JKS with a server key protected by the store
// password, the intermediate CA key protected by a different password and
// the root CA as a trusted certificate.
func writeKeyStore(t *testing.T) string {
	t.Helper()
	now := time.Now()
	serverCert := keystore.Certificate{Type: "X509", Content: readDER(t, chainFile("server.crt"))}
	intermediateCert := keystore.Certificate{Type: "X509", Content: readDER(t, chainFile("intermediate-ca.crt"))}
	rootCert := keystore.Certificate{Type: "X509", Content: readDER(t, chainFile("root-ca.crt"))}

	ks := keystore.New()
	require.NoError(t, ks.SetPrivateKeyEntry("server", keystore.PrivateKeyEntry{
		CreationTime:     now,
		PrivateKey:       readDER(t, chainFile("server.key")),
		CertificateChain: []keystore.Certificate{serverCert, intermediateCert},
	}, []byte(storePassword)))
	require.NoError(t, ks.SetPrivateKeyEntry("intermediate", keystore.PrivateKeyEntry{
		CreationTime:     now,
		PrivateKey:       readDER(t, chainFile("intermediate-ca.key")),
		CertificateChain: []keystore.Certificate{intermediateCert},
	}, []byte(otherPassword)))
	require.NoError(t, ks.SetTrustedCertificateEntry("root", keystore.TrustedCertificateEntry{
		CreationTime: now,
		Certificate:  rootCert,
	}))

	path := filepath.Join(t.TempDir(), "store.jks")
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, ks.Store(f, []byte(storePassword)))
	require.NoError(t, f.Close())
	return path
}

func TestParseJKS_Success(t *testing.T) {
	info, err := jks.ParseJKS(writeKeyStore(t), storePassword)
	require.NoError(t, err)

	assert.Equal(t, 3, info.AliasCount)

	certsByAlias := map[string][]string{}
	for _, c := range info.Certificates {
		certsByAlias[c.Alias] = append(certsByAlias[c.Alias], c.Cert.CommonName)
	}
	assert.Equal(t, []string{"localhost", "Test Intermediate CA"}, certsByAlias["server"])
	assert.Equal(t, []string{"Test Intermediate CA"}, certsByAlias["intermediate"],
		"certificate chain must be listed even when the key cannot be decrypted")
	assert.Equal(t, []string{"Test Root CA"}, certsByAlias["root"])

	require.Len(t, info.PrivateKeys, 1)
	assert.Equal(t, "server", info.PrivateKeys[0].Alias)
	assert.Equal(t, "RSA", info.PrivateKeys[0].Key.KeyType)

	require.Len(t, info.UnreadableKeys, 1)
	assert.Equal(t, "intermediate", info.UnreadableKeys[0].Alias)
	assert.NotEmpty(t, info.UnreadableKeys[0].Reason)
}

func TestParseJKS_PasswordErrors(t *testing.T) {
	path := writeKeyStore(t)

	tests := []struct {
		name     string
		password string
		wantErr  error
	}{
		{"missing password", "", jks.ErrPasswordRequired},
		{"wrong password", "wrongpass", jks.ErrIncorrectPassword},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := jks.ParseJKS(path, tt.password)
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestParseJKS_InvalidFile(t *testing.T) {
	store, err := os.ReadFile(writeKeyStore(t))
	require.NoError(t, err)

	tests := []struct {
		name     string
		path     string
		password string
	}{
		{"PEM certificate", chainFile("server.crt"), ""},
		{"PEM certificate with password", chainFile("server.crt"), storePassword},
		{"truncated keystore", writeTemp(t, store[:len(store)/2]), ""},
		{"missing file", filepath.Join(t.TempDir(), "missing.jks"), storePassword},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := jks.ParseJKS(tt.path, tt.password)
			require.Error(t, err)
			assert.NotErrorIs(t, err, jks.ErrPasswordRequired)
			assert.NotErrorIs(t, err, jks.ErrIncorrectPassword)
		})
	}
}

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data.jks")
	require.NoError(t, os.WriteFile(path, data, 0600))
	return path
}
