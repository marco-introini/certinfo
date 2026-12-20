package pkcs12

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"os"
	"strings"

	"github.com/marco-introini/certinfo/pkg/certificate"
	"github.com/marco-introini/certinfo/pkg/privatekey"
	"software.sslmate.com/src/go-pkcs12"
)

type pfxPdu struct {
	Version  int
	AuthSafe asn1.RawValue
	MacData  asn1.RawValue
}

type digestInfo struct {
	DigestAlgorithm asn1.RawValue
	Digest          []byte
}

func getMacAlgorithmAndIterations(data []byte) (string, int) {
	var pdu pfxPdu
	_, err := asn1.Unmarshal(data, &pdu)
	if err != nil || len(pdu.MacData.Bytes) == 0 {
		return "", 0
	}

	// Use FullBytes to include the ASN.1 tag and length for proper parsing
	macDataBytes := pdu.MacData.FullBytes

	// MacData structure per RFC 7292:
	// SEQUENCE {
	//     mac DigestInfo,
	//     macSalt OCTET STRING,
	//     iterations INTEGER DEFAULT 1
	// }
	type macDataContent struct {
		Mac        digestInfo
		MacSalt    []byte
		Iterations int `asn1:"optional,default:1"`
	}

	var macParsed macDataContent
	_, err = asn1.Unmarshal(macDataBytes, &macParsed)
	if err != nil {
		// Try parsing just the DigestInfo
		var digest digestInfo
		_, err = asn1.Unmarshal(macDataBytes, &digest)
		if err != nil || len(digest.DigestAlgorithm.FullBytes) == 0 {
			return "", 0
		}
		var oid asn1.ObjectIdentifier
		_, err = asn1.Unmarshal(digest.DigestAlgorithm.FullBytes, &oid)
		if err != nil {
			return "", 0
		}
		return oidToName(oid.String()), 1 // Default iteration
	}

	if len(macParsed.Mac.DigestAlgorithm.FullBytes) == 0 {
		return "", 0
	}

	// DigestAlgorithm contains AlgorithmIdentifier which is a SEQUENCE { OID, parameters }
	// We need to extract the OID from within this SEQUENCE
	type algorithmIdentifier struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}

	var algoId algorithmIdentifier
	_, err = asn1.Unmarshal(macParsed.Mac.DigestAlgorithm.FullBytes, &algoId)
	if err != nil {
		// Fallback: try to find OID bytes directly
		return extractOIDFromBytes(macParsed.Mac.DigestAlgorithm.FullBytes), macParsed.Iterations
	}

	return oidToName(algoId.Algorithm.String()), macParsed.Iterations
}

func extractOIDFromBytes(data []byte) string {
	// Look for OID tag (0x06) followed by length
	for i := 0; i < len(data)-2; i++ {
		if data[i] == 0x06 {
			length := int(data[i+1])
			if i+2+length <= len(data) {
				oidBytes := append([]byte{0x06, byte(length)}, data[i+2:i+2+length]...)
				var oid asn1.ObjectIdentifier
				if _, err := asn1.Unmarshal(oidBytes, &oid); err == nil {
					return oidToName(oid.String())
				}
			}
		}
	}
	return ""
}

func getKeyEncryptionAlgorithm(data []byte) string {
	// Check for legacy PBE with 3DES first (most common in legacy P12)
	// pbeWithSHA1And3-KeyTripleDES-CBC = 1.2.840.113549.1.12.1.3
	pbe3DESBytes := []byte{0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03}
	if findOIDBytes(data, pbe3DESBytes) {
		return "3-Key TripleDES (PBE)"
	}

	// Check for modern AES encryption via PBES2
	// aes256-CBC = 2.16.840.1.101.3.4.1.42
	aes256CBCBytes := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a}
	// aes192-CBC = 2.16.840.1.101.3.4.1.22
	aes192CBCBytes := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16}
	// aes128-CBC = 2.16.840.1.101.3.4.1.2
	aes128CBCBytes := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02}

	if findOIDBytes(data, aes256CBCBytes) {
		return "AES-256-CBC"
	}
	if findOIDBytes(data, aes192CBCBytes) {
		return "AES-192-CBC"
	}
	if findOIDBytes(data, aes128CBCBytes) {
		return "AES-128-CBC"
	}

	// Check for raw 3DES OID
	// des-EDE3-CBC = 1.2.840.113549.3.7
	des3Bytes := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07}
	if findOIDBytes(data, des3Bytes) {
		return "3-Key TripleDES"
	}

	return ""
}

func getCertEncryptionAlgorithm(data []byte) string {
	// Check for legacy PBE with RC2 first (most common in legacy P12)
	// pbeWithSHA1And40BitRC2-CBC = 1.2.840.113549.1.12.1.6
	pbeRC2Bytes := []byte{0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06}
	if findOIDBytes(data, pbeRC2Bytes) {
		return "RC2-40-CBC (PBE)"
	}

	// Check for modern AES encryption via PBES2
	// aes256-CBC = 2.16.840.1.101.3.4.1.42
	aes256CBCBytes := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a}
	// aes192-CBC = 2.16.840.1.101.3.4.1.22
	aes192CBCBytes := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16}
	// aes128-CBC = 2.16.840.1.101.3.4.1.2
	aes128CBCBytes := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02}

	if findOIDBytes(data, aes256CBCBytes) {
		return "AES-256-CBC"
	}
	if findOIDBytes(data, aes192CBCBytes) {
		return "AES-192-CBC"
	}
	if findOIDBytes(data, aes128CBCBytes) {
		return "AES-128-CBC"
	}

	// Check for raw RC2 OID
	// rc2CBC = 1.2.840.113549.3.2
	rc2Bytes := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x02}
	if findOIDBytes(data, rc2Bytes) {
		return "RC2-40-CBC"
	}

	return ""
}

func getKdfAlgorithm(data []byte) string {
	// Check for PBES2 (modern files with PBKDF2)
	// OID: 1.2.840.113549.1.5.13
	pbes2Bytes := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d}
	if findOIDBytes(data, pbes2Bytes) {
		// Check for PBKDF2 OID: 1.2.840.113549.1.5.12
		pbkdf2Bytes := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c}
		if findOIDBytes(data, pbkdf2Bytes) {
			return "PBKDF2"
		}
		return "PBES2"
	}

	// Check for legacy PBE algorithms
	// pbeWithSHA1And3KeyTripleDESCBC = 1.2.840.113549.1.12.1.3
	pbe3DESBytes := []byte{0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03}
	// pbeWithSHA1And40BitRC2CBC = 1.2.840.113549.1.12.1.6
	pbeRC2Bytes := []byte{0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06}

	if findOIDBytes(data, pbe3DESBytes) || findOIDBytes(data, pbeRC2Bytes) {
		return "PBKDF1"
	}

	return ""
}

func findOIDBytes(data, oidBytes []byte) bool {
	if len(oidBytes) > len(data) {
		return false
	}
	for i := 0; i <= len(data)-len(oidBytes); i++ {
		if string(data[i:i+len(oidBytes)]) == string(oidBytes) {
			return true
		}
	}
	return false
}

func oidToName(oid string) string {
	switch oid {
	case "1.3.14.3.2.26":
		return "SHA-1"
	case "2.16.840.1.101.3.4.2.1":
		return "SHA-256"
	case "2.16.840.1.101.3.4.2.2":
		return "SHA-384"
	case "2.16.840.1.101.3.4.2.3":
		return "SHA-512"
	case "1.2.840.113549.2.5":
		return "MD5"
	default:
		return oid
	}
}

type P12Info struct {
	Filename                string
	Encoding                string
	EncryptionAlgorithm     string
	MacAlgorithm            string
	MacIterations           int
	KdfAlgorithm            string
	KeyEncryptionAlgorithm  string
	CertEncryptionAlgorithm string
	CertificateCount        int
	PrivateKeyCount         int
	Certificates            []P12Certificate
	PrivateKeys             []P12Key
}

type P12Certificate struct {
	Cert          *certificate.CertificateInfo
	HasPrivateKey bool
}

type P12Key struct {
	Key *privatekey.KeyInfo
}

var ErrEncryptedP12 = fmt.Errorf("PKCS#12 file is encrypted, password required")
var ErrNoEntries = fmt.Errorf("no certificates or private keys found in PKCS#12 file")

func isBERError(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "indefinite length") || strings.Contains(msg, "not DER")
}

func parseP12Data(data []byte, filename string, password string) (*P12Info, error) {
	encoding := "PKCS#12"

	privateKey, leafCert, caCerts, err := pkcs12.DecodeChain(data, password)
	if err != nil && isBERError(err) {
		derData, convertErr := berToDER(data)
		if convertErr != nil {
			return nil, fmt.Errorf("PKCS#12 file uses BER encoding that could not be converted: %w", convertErr)
		}
		privateKey, leafCert, caCerts, err = pkcs12.DecodeChain(derData, password)
		if err == nil {
			data = derData
			encoding = "PKCS#12 (BER)"
		} else if isBERError(err) {
			return nil, fmt.Errorf("PKCS#12 file uses nested BER encoding that is not supported; convert it to DER with: openssl pkcs12 -in file.p12 -out fixed.p12 -export")
		}
	}

	if err != nil {
		if strings.Contains(err.Error(), "incorrect password") ||
			strings.Contains(err.Error(), "invalid password") ||
			strings.Contains(err.Error(), "pkcs12: decryption error") ||
			strings.Contains(err.Error(), "decryption password incorrect") ||
			strings.Contains(err.Error(), "password incorrect") ||
			strings.Contains(err.Error(), "pkcs12:") {
			return nil, ErrEncryptedP12
		}
		return nil, fmt.Errorf("invalid PKCS#12 file: %w", err)
	}

	// BER normalization keeps the structure intact, so the algorithms reported
	// are those of the original file.
	macAlgorithm, macIterations := getMacAlgorithmAndIterations(data)
	kdfAlgorithm := getKdfAlgorithm(data)
	keyEncryptionAlgo := getKeyEncryptionAlgorithm(data)
	certEncryptionAlgo := getCertEncryptionAlgorithm(data)

	p12Info := &P12Info{
		Filename:                filename,
		Encoding:                encoding,
		MacAlgorithm:            macAlgorithm,
		MacIterations:           macIterations,
		KdfAlgorithm:            kdfAlgorithm,
		KeyEncryptionAlgorithm:  keyEncryptionAlgo,
		CertEncryptionAlgorithm: certEncryptionAlgo,
		CertificateCount:        0,
		PrivateKeyCount:         0,
		Certificates:            []P12Certificate{},
		PrivateKeys:             []P12Key{},
	}

	if leafCert != nil {
		certInfo, err := certificate.ParseCertificateFromBytes(leafCert.Raw)
		if err == nil {
			certInfo.Filename = filename
			p12Info.Certificates = append(p12Info.Certificates, P12Certificate{
				Cert:          certInfo,
				HasPrivateKey: privateKey != nil,
			})
			p12Info.CertificateCount++
		}
	}

	for _, caCert := range caCerts {
		certInfo, err := certificate.ParseCertificateFromBytes(caCert.Raw)
		if err == nil {
			certInfo.Filename = filename
			p12Info.Certificates = append(p12Info.Certificates, P12Certificate{
				Cert:          certInfo,
				HasPrivateKey: false,
			})
			p12Info.CertificateCount++
		}
	}

	if privateKey != nil {
		var keyBytes []byte

		switch key := privateKey.(type) {
		case *rsa.PrivateKey:
			keyBytes = x509.MarshalPKCS1PrivateKey(key)
		case *ecdsa.PrivateKey:
			var err error
			keyBytes, err = x509.MarshalECPrivateKey(key)
			if err != nil {
				return nil, fmt.Errorf("failed to marshal ECDSA key: %w", err)
			}
		case ed25519.PrivateKey:
			var err error
			keyBytes, err = x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				return nil, fmt.Errorf("failed to marshal Ed25519 key: %w", err)
			}
		default:
			return nil, fmt.Errorf("unsupported private key type: %T", privateKey)
		}

		keyInfo, err := privatekey.ParsePrivateKeyFromBytes(keyBytes, filename, password)
		if err == nil {
			keyInfo.Filename = filename
			keyInfo.Encoding = encoding
			p12Info.PrivateKeys = append(p12Info.PrivateKeys, P12Key{Key: keyInfo})
			p12Info.PrivateKeyCount++
		}
	}

	if p12Info.CertificateCount == 0 && p12Info.PrivateKeyCount == 0 {
		return nil, ErrNoEntries
	}

	return p12Info, nil
}

func ParseP12(filePath string, password ...string) (*P12Info, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	pwd := ""
	if len(password) > 0 {
		pwd = password[0]
	}

	return parseP12Data(data, filePath, pwd)
}

func ParseP12FromBytes(data []byte, filename string, password ...string) (*P12Info, error) {
	pwd := ""
	if len(password) > 0 {
		pwd = password[0]
	}

	return parseP12Data(data, filename, pwd)
}
