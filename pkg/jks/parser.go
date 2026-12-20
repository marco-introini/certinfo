package jks

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/marco-introini/certinfo/pkg/certificate"
	"github.com/marco-introini/certinfo/pkg/privatekey"
	"github.com/pavlo-v-chernykh/keystore-go/v4"
)

// JKSCertificate wraps a parsed certificate extracted from a JKS store.
type JKSCertificate struct {
	Alias string
	Cert  *certificate.CertificateInfo
}

// JKSPrivateKey wraps a parsed private key extracted from a JKS store.
type JKSPrivateKey struct {
	Alias string
	Key   *privatekey.KeyInfo
}

// JKSUnreadableKey reports a private key entry that could not be decrypted
// or parsed, typically because its password differs from the store password.
type JKSUnreadableKey struct {
	Alias  string
	Reason string
}

// JKSInfo contains the contents of a Java KeyStore file.
type JKSInfo struct {
	Filename       string
	AliasCount     int
	Certificates   []JKSCertificate
	PrivateKeys    []JKSPrivateKey
	UnreadableKeys []JKSUnreadableKey
}

var ErrPasswordRequired = errors.New("JKS file is protected, password required")
var ErrIncorrectPassword = errors.New("incorrect password for JKS file")

// keystore-go does not export its integrity check error.
const invalidDigestMessage = "got invalid digest"

// ParseJKS reads a Java KeyStore file and parses its certificates and private keys.
func ParseJKS(filePath string, password ...string) (*JKSInfo, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	pwd := ""
	if len(password) > 0 {
		pwd = password[0]
	}

	ks := keystore.New()
	if err := ks.Load(bytes.NewReader(data), []byte(pwd)); err != nil {
		if strings.Contains(err.Error(), invalidDigestMessage) {
			if pwd == "" {
				return nil, ErrPasswordRequired
			}
			return nil, ErrIncorrectPassword
		}
		return nil, fmt.Errorf("invalid JKS file: %w", err)
	}

	info := &JKSInfo{
		Filename:     filePath,
		Certificates: []JKSCertificate{},
		PrivateKeys:  []JKSPrivateKey{},
	}

	for _, alias := range ks.Aliases() {
		if ks.IsPrivateKeyEntry(alias) {
			chain, err := ks.GetPrivateKeyEntryCertificateChain(alias)
			if err == nil {
				for _, cert := range chain {
					certInfo, err := certificate.ParseCertificateFromBytes(cert.Content)
					if err == nil {
						certInfo.Filename = filePath
						info.Certificates = append(info.Certificates, JKSCertificate{
							Alias: alias,
							Cert:  certInfo,
						})
					}
				}
			}

			entry, err := ks.GetPrivateKeyEntry(alias, []byte(pwd))
			if err != nil {
				info.UnreadableKeys = append(info.UnreadableKeys, JKSUnreadableKey{
					Alias:  alias,
					Reason: "cannot decrypt private key (key password differs from store password?)",
				})
				continue
			}

			keyInfo, err := privatekey.ParsePrivateKeyFromBytes(entry.PrivateKey, filePath, pwd)
			if err != nil {
				info.UnreadableKeys = append(info.UnreadableKeys, JKSUnreadableKey{
					Alias:  alias,
					Reason: fmt.Sprintf("unsupported private key: %v", err),
				})
				continue
			}
			keyInfo.Filename = filePath
			info.PrivateKeys = append(info.PrivateKeys, JKSPrivateKey{
				Alias: alias,
				Key:   keyInfo,
			})
		} else if ks.IsTrustedCertificateEntry(alias) {
			entry, err := ks.GetTrustedCertificateEntry(alias)
			if err != nil {
				continue
			}

			certInfo, err := certificate.ParseCertificateFromBytes(entry.Certificate.Content)
			if err == nil {
				certInfo.Filename = filePath
				info.Certificates = append(info.Certificates, JKSCertificate{
					Alias: alias,
					Cert:  certInfo,
				})
			}
		}
	}

	info.AliasCount = len(ks.Aliases())
	return info, nil
}
