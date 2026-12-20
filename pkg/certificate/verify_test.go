package certificate_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"

	"github.com/marco-introini/certinfo/pkg/certificate"
)

type testCA struct {
	cert   *x509.Certificate
	key    crypto.Signer
	caFile string
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	caFile := filepath.Join(t.TempDir(), "ca.crt")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))

	return &testCA{cert: cert, key: key, caFile: caFile}
}

func (ca *testCA) issueLeaf(t *testing.T, serial int64, crlURLs, ocspURLs []string) *certificate.CertificateInfo {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "server.test.local"},
		DNSNames:              []string{"server.test.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(12 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CRLDistributionPoints: crlURLs,
		OCSPServer:            ocspURLs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	info, err := certificate.ParseCertificateFromBytes(der)
	require.NoError(t, err)
	return info
}

func (ca *testCA) crl(t *testing.T, nextUpdate time.Time, revoked ...*big.Int) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Hour),
		NextUpdate: nextUpdate,
	}
	for _, serial := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: time.Now().Add(-time.Minute),
		})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.cert, ca.key)
	require.NoError(t, err)
	return der
}

func (ca *testCA) ocspResponse(t *testing.T, serial *big.Int, status int, nextUpdate time.Time) []byte {
	t.Helper()
	resp, err := ocsp.CreateResponse(ca.cert, ca.cert, ocsp.Response{
		Status:       status,
		SerialNumber: serial,
		ThisUpdate:   time.Now().Add(-time.Hour),
		NextUpdate:   nextUpdate,
		RevokedAt:    time.Now().Add(-time.Minute),
	}, ca.key)
	require.NoError(t, err)
	return resp
}

func serveBytes(t *testing.T, body func() []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write(body())
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestVerify_CRL(t *testing.T) {
	const leafSerial = 4242

	tests := []struct {
		name    string
		crl     func(ca, other *testCA, t *testing.T) []byte
		wantErr string
	}{
		{
			name: "valid empty CRL",
			crl: func(ca, _ *testCA, t *testing.T) []byte {
				return ca.crl(t, time.Now().Add(time.Hour))
			},
		},
		{
			name: "certificate revoked",
			crl: func(ca, _ *testCA, t *testing.T) []byte {
				return ca.crl(t, time.Now().Add(time.Hour), big.NewInt(leafSerial))
			},
			wantErr: "revoked",
		},
		{
			name: "CRL signed by another CA",
			crl: func(_, other *testCA, t *testing.T) []byte {
				return other.crl(t, time.Now().Add(time.Hour))
			},
			wantErr: "invalid signature",
		},
		{
			name: "expired CRL",
			crl: func(ca, _ *testCA, t *testing.T) []byte {
				return ca.crl(t, time.Now().Add(-time.Minute))
			},
			wantErr: "expired",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ca := newTestCA(t, "Test Revocation CA")
			other := newTestCA(t, "Test Revocation CA")
			srv := serveBytes(t, func() []byte { return tt.crl(ca, other, t) })
			leaf := ca.issueLeaf(t, leafSerial, []string{srv.URL + "/ca.crl"}, nil)

			err := leaf.Verify(certificate.VerifyOptions{CAFiles: []string{ca.caFile}, CheckCRL: true})
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestVerify_CRLUnsupportedScheme(t *testing.T) {
	ca := newTestCA(t, "Test Revocation CA")
	leaf := ca.issueLeaf(t, 7, []string{"ldap://ldap.test.local/cn=Test%20CA?certificateRevocationList"}, nil)

	err := leaf.Verify(certificate.VerifyOptions{CAFiles: []string{ca.caFile}, CheckCRL: true})
	require.ErrorContains(t, err, "no supported")
}

func TestVerify_OCSP(t *testing.T) {
	const leafSerial = 9001

	tests := []struct {
		name    string
		resp    func(ca *testCA, t *testing.T) []byte
		wantErr string
	}{
		{
			name: "good status",
			resp: func(ca *testCA, t *testing.T) []byte {
				return ca.ocspResponse(t, big.NewInt(leafSerial), ocsp.Good, time.Now().Add(time.Hour))
			},
		},
		{
			name: "revoked status",
			resp: func(ca *testCA, t *testing.T) []byte {
				return ca.ocspResponse(t, big.NewInt(leafSerial), ocsp.Revoked, time.Now().Add(time.Hour))
			},
			wantErr: "revoked",
		},
		{
			name: "response for a different certificate",
			resp: func(ca *testCA, t *testing.T) []byte {
				return ca.ocspResponse(t, big.NewInt(leafSerial+1), ocsp.Good, time.Now().Add(time.Hour))
			},
			wantErr: "no valid OCSP response",
		},
		{
			name: "stale response",
			resp: func(ca *testCA, t *testing.T) []byte {
				return ca.ocspResponse(t, big.NewInt(leafSerial), ocsp.Good, time.Now().Add(-time.Minute))
			},
			wantErr: "stale",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ca := newTestCA(t, "Test OCSP CA")
			srv := serveBytes(t, func() []byte { return tt.resp(ca, t) })
			leaf := ca.issueLeaf(t, leafSerial, nil, []string{srv.URL})

			err := leaf.Verify(certificate.VerifyOptions{CAFiles: []string{ca.caFile}, CheckOCSP: true})
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestVerify_RevocationOnTrustAnchor(t *testing.T) {
	ca := newTestCA(t, "Test Anchor CA")
	info, err := certificate.ParseCertificateFromBytes(ca.cert.Raw)
	require.NoError(t, err)

	require.NoError(t, info.Verify(certificate.VerifyOptions{CAFiles: []string{ca.caFile}}))

	err = info.Verify(certificate.VerifyOptions{CAFiles: []string{ca.caFile}, CheckOCSP: true})
	require.ErrorContains(t, err, "trust anchor")
}
