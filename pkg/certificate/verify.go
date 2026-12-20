package certificate

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"
)

// VerifyOptions contains optional parameters for certificate chain verification.
type VerifyOptions struct {
	CAFiles   []string
	Roots     *x509.CertPool
	CheckCRL  bool
	CheckOCSP bool
}

// Verify validates the certificate against the provided roots or the system
// trust store. Returns nil if the chain is valid.
func (c *CertificateInfo) Verify(opts VerifyOptions) error {
	if c == nil || c.x509Certificate == nil {
		return fmt.Errorf("certificate is required")
	}

	roots := opts.Roots
	if len(opts.CAFiles) > 0 {
		pool := x509.NewCertPool()
		for _, caFile := range opts.CAFiles {
			data, err := os.ReadFile(caFile)
			if err != nil {
				return fmt.Errorf("failed to read CA file %s: %w", caFile, err)
			}
			if !pool.AppendCertsFromPEM(data) {
				return fmt.Errorf("no valid CA certificates found in %s", caFile)
			}
		}
		roots = pool
	}

	verifyOpts := x509.VerifyOptions{
		Roots:         roots,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		Intermediates: x509.NewCertPool(),
	}

	chains, err := c.x509Certificate.Verify(verifyOpts)
	if err != nil {
		return err
	}

	if !opts.CheckCRL && !opts.CheckOCSP {
		return nil
	}

	issuer, err := issuerFromChains(chains)
	if err != nil {
		return err
	}

	if opts.CheckCRL {
		if err := c.checkCRL(issuer); err != nil {
			return err
		}
	}

	if opts.CheckOCSP {
		if err := c.checkOCSP(issuer); err != nil {
			return err
		}
	}

	return nil
}

const maxRevocationResponseSize = 32 << 20

var revocationClient = &http.Client{Timeout: 30 * time.Second}

func issuerFromChains(chains [][]*x509.Certificate) (*x509.Certificate, error) {
	if len(chains) == 0 || len(chains[0]) < 2 {
		return nil, fmt.Errorf("cannot check revocation: certificate has no issuer in the verified chain (it is a trust anchor)")
	}
	return chains[0][1], nil
}

func (c *CertificateInfo) checkCRL(issuer *x509.Certificate) error {
	if len(c.CRLDistributionPoints) == 0 {
		return fmt.Errorf("no CRL distribution points available")
	}

	checked := 0
	for _, crlURL := range c.CRLDistributionPoints {
		if !strings.HasPrefix(crlURL, "http://") && !strings.HasPrefix(crlURL, "https://") {
			continue
		}

		crl, err := fetchCRL(crlURL)
		if err != nil {
			return fmt.Errorf("failed to fetch CRL from %s: %w", crlURL, err)
		}

		if err := crl.CheckSignatureFrom(issuer); err != nil {
			return fmt.Errorf("CRL from %s has an invalid signature: %w", crlURL, err)
		}

		if !crl.NextUpdate.IsZero() && time.Now().After(crl.NextUpdate) {
			return fmt.Errorf("CRL from %s is expired", crlURL)
		}

		serial := c.x509Certificate.SerialNumber
		for _, revoked := range crl.RevokedCertificateEntries {
			if revoked.SerialNumber.Cmp(serial) == 0 {
				return fmt.Errorf("certificate was revoked by CRL %s", crlURL)
			}
		}
		checked++
	}

	if checked == 0 {
		return fmt.Errorf("no supported (HTTP/HTTPS) CRL distribution points available")
	}

	return nil
}

func (c *CertificateInfo) checkOCSP(issuer *x509.Certificate) error {
	if len(c.OCSPServers) == 0 {
		return fmt.Errorf("no OCSP servers available")
	}

	req, err := ocsp.CreateRequest(c.x509Certificate, issuer, nil)
	if err != nil {
		return fmt.Errorf("failed to create OCSP request: %w", err)
	}

	var errs []error
	for _, server := range c.OCSPServers {
		resp, err := postOCSP(server, req)
		if err != nil {
			errs = append(errs, fmt.Errorf("OCSP request to %s failed: %w", server, err))
			continue
		}

		parsed, err := ocsp.ParseResponseForCert(resp, c.x509Certificate, issuer)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to parse OCSP response from %s: %w", server, err))
			continue
		}

		now := time.Now()
		if parsed.ThisUpdate.After(now) {
			errs = append(errs, fmt.Errorf("OCSP response from %s is not yet valid", server))
			continue
		}
		if !parsed.NextUpdate.IsZero() && now.After(parsed.NextUpdate) {
			errs = append(errs, fmt.Errorf("OCSP response from %s is stale", server))
			continue
		}

		switch parsed.Status {
		case ocsp.Good:
			return nil
		case ocsp.Revoked:
			return fmt.Errorf("certificate revoked according to OCSP %s", server)
		case ocsp.Unknown:
			return fmt.Errorf("OCSP %s returned unknown status", server)
		default:
			return fmt.Errorf("OCSP %s returned unexpected status %d", server, parsed.Status)
		}
	}

	return fmt.Errorf("no valid OCSP response received: %w", errors.Join(errs...))
}

func postOCSP(url string, req []byte) ([]byte, error) {
	resp, err := revocationClient.Post(url, "application/ocsp-request", bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	return io.ReadAll(io.LimitReader(resp.Body, maxRevocationResponseSize))
}

func fetchCRL(url string) (*x509.RevocationList, error) {
	resp, err := revocationClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRevocationResponseSize))
	if err != nil {
		return nil, err
	}

	return x509.ParseRevocationList(data)
}
