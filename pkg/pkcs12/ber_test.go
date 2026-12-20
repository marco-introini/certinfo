package pkcs12

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gopkcs12 "software.sslmate.com/src/go-pkcs12"
)

// toBER re-encodes DER the way Java and Windows do: every constructed
// element gets an indefinite length and long OCTET STRINGs are split into
// constructed segments. Primitive contents are left untouched.
func toBER(t *testing.T, der []byte) []byte {
	t.Helper()
	var out []byte
	for len(der) > 0 {
		var rv asn1.RawValue
		rest, err := asn1.Unmarshal(der, &rv)
		require.NoError(t, err)
		tag := rv.FullBytes[0]
		switch {
		case rv.IsCompound:
			out = append(out, tag, 0x80)
			out = append(out, toBER(t, rv.Bytes)...)
			out = append(out, 0, 0)
		case tag == 0x04 && len(rv.Bytes) > 64:
			out = append(out, 0x24, 0x80)
			for chunk := rv.Bytes; len(chunk) > 0; {
				n := min(64, len(chunk))
				out = append(out, 0x04, byte(n))
				out = append(out, chunk[:n]...)
				chunk = chunk[n:]
			}
			out = append(out, 0, 0)
		default:
			out = append(out, rv.FullBytes...)
		}
		der = rest
	}
	return out
}

func readPEMBlock(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block, "no PEM block in %s", path)
	return block.Bytes
}

func chainP12(t *testing.T, encoder *gopkcs12.Encoder, password string) []byte {
	t.Helper()
	key, err := x509.ParsePKCS8PrivateKey(readPEMBlock(t, getTestP12Path("chain/server.key")))
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(readPEMBlock(t, getTestP12Path("chain/server.crt")))
	require.NoError(t, err)
	intermediate, err := x509.ParseCertificate(readPEMBlock(t, getTestP12Path("chain/intermediate-ca.crt")))
	require.NoError(t, err)
	root, err := x509.ParseCertificate(readPEMBlock(t, getTestP12Path("chain/root-ca.crt")))
	require.NoError(t, err)

	data, err := encoder.Encode(key, leaf, []*x509.Certificate{intermediate, root}, password)
	require.NoError(t, err)
	return data
}

func TestParseP12FromBytes_BERMatchesDER(t *testing.T) {
	const password = "testpass"

	tests := []struct {
		name    string
		encoder *gopkcs12.Encoder
	}{
		{"legacy RC2/3DES", gopkcs12.LegacyRC2},
		{"legacy DES", gopkcs12.LegacyDES},
		{"modern AES", gopkcs12.Modern2023},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			der := chainP12(t, tt.encoder, password)
			ber := toBER(t, der)
			require.NotEqual(t, der, ber)

			fromDER, err := ParseP12FromBytes(der, "chain.p12", password)
			require.NoError(t, err)
			fromBER, err := ParseP12FromBytes(ber, "chain.p12", password)
			require.NoError(t, err)

			assert.True(t, strings.Contains(fromBER.Encoding, "BER"))
			assert.Equal(t, 3, fromBER.CertificateCount, "CA certificates must be preserved")
			assert.Equal(t, 1, fromBER.PrivateKeyCount)
			assert.Equal(t, fromDER.MacAlgorithm, fromBER.MacAlgorithm)
			assert.Equal(t, fromDER.MacIterations, fromBER.MacIterations)
			assert.Equal(t, fromDER.KdfAlgorithm, fromBER.KdfAlgorithm)
			assert.Equal(t, fromDER.KeyEncryptionAlgorithm, fromBER.KeyEncryptionAlgorithm)
			assert.Equal(t, fromDER.CertEncryptionAlgorithm, fromBER.CertEncryptionAlgorithm)
		})
	}
}

func TestParseP12_BERFileReportsOriginalAlgorithms(t *testing.T) {
	p12, err := ParseP12(getTestP12Path("p12-format/server-ber-indefinite.pfx"), "testpass")
	require.NoError(t, err)

	assert.Equal(t, "SHA-1", p12.MacAlgorithm)
	assert.Equal(t, "3-Key TripleDES (PBE)", p12.KeyEncryptionAlgorithm)
	assert.Equal(t, "RC2-40-CBC (PBE)", p12.CertEncryptionAlgorithm)
}

func TestBerToDER_InvalidInput(t *testing.T) {
	deep := []byte{}
	for range berMaxDepth + 2 {
		deep = append(deep, 0x30, 0x80)
	}

	tests := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"truncated length", []byte{0x30}},
		{"missing end of contents", []byte{0x30, 0x80, 0x02, 0x01, 0x01}},
		{"primitive with indefinite length", []byte{0x04, 0x80, 0x00, 0x00}},
		{"definite length beyond data", []byte{0x30, 0x10, 0x02, 0x01}},
		{"trailing bytes", []byte{0x02, 0x01, 0x01, 0xff}},
		{"bad segment in constructed octet string", []byte{0x24, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00}},
		{"nesting too deep", deep},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := berToDER(tt.data)
			assert.Error(t, err)
		})
	}
}

func TestBerToDER_LongLength(t *testing.T) {
	content := make([]byte, 300)
	ber := append([]byte{0x24, 0x80, 0x04, 0x81, 0xc8}, content[:200]...)
	ber = append(ber, 0x04, 0x64)
	ber = append(ber, content[200:]...)
	ber = append(ber, 0, 0)

	der, err := berToDER(ber)
	require.NoError(t, err)
	assert.Equal(t, []byte{0x04, 0x82, 0x01, 0x2c}, der[:4])
	assert.Len(t, der, 304)
}
