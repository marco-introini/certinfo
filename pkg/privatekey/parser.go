package privatekey

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	certpem "github.com/marco-introini/certinfo/pkg/pem"
)

type KeyInfo struct {
	Filename      string
	Encoding      string
	KeyType       string
	Algorithm     string
	Bits          int
	Curve         string
	IsQuantumSafe bool
	IsWeak        bool
	WeakReasons   []string
	raw           any
}

type KeySummary struct {
	Filename      string
	Encoding      string
	KeyType       string
	Bits          int
	Curve         string
	IsQuantumSafe bool
}

func isPQCCheck(algo string) bool {
	lowerAlgo := strings.ToLower(algo)
	return strings.Contains(lowerAlgo, "ml-kem") ||
		strings.Contains(lowerAlgo, "ml-dsa") ||
		strings.Contains(lowerAlgo, "slh-dsa") ||
		strings.Contains(lowerAlgo, "fn-dsa") ||
		strings.Contains(lowerAlgo, "falcon") ||
		strings.Contains(lowerAlgo, "dilithium") ||
		strings.Contains(lowerAlgo, "kyber") ||
		strings.Contains(lowerAlgo, "sphincs") ||
		strings.Contains(lowerAlgo, "rainbow")
}

func detectPQCFromText(data []byte) []string {
	var pqcTypes []string
	dataStr := string(data)
	if strings.Contains(dataStr, "ML-DSA-44") || strings.Contains(dataStr, "MLDSA44") {
		pqcTypes = append(pqcTypes, "ML-DSA-44")
	}
	if strings.Contains(dataStr, "ML-DSA-65") || strings.Contains(dataStr, "MLDSA65") {
		pqcTypes = append(pqcTypes, "ML-DSA-65")
	}
	if strings.Contains(dataStr, "ML-DSA-87") || strings.Contains(dataStr, "MLDSA87") {
		pqcTypes = append(pqcTypes, "ML-DSA-87")
	}
	if strings.Contains(dataStr, "ML-KEM-512") || strings.Contains(dataStr, "MLKEM512") {
		pqcTypes = append(pqcTypes, "ML-KEM-512")
	}
	if strings.Contains(dataStr, "ML-KEM-768") || strings.Contains(dataStr, "MLKEM768") {
		pqcTypes = append(pqcTypes, "ML-KEM-768")
	}
	if strings.Contains(dataStr, "ML-KEM-1024") || strings.Contains(dataStr, "MLKEM1024") {
		pqcTypes = append(pqcTypes, "ML-KEM-1024")
	}
	if strings.Contains(dataStr, "SLH-DSA-SHA2-128S") {
		pqcTypes = append(pqcTypes, "SLH-DSA-SHA2-128S")
	}
	if strings.Contains(dataStr, "SLH-DSA-SHA2-128F") {
		pqcTypes = append(pqcTypes, "SLH-DSA-SHA2-128F")
	}
	if strings.Contains(dataStr, "SLH-DSA-SHA2-192S") {
		pqcTypes = append(pqcTypes, "SLH-DSA-SHA2-192S")
	}
	if strings.Contains(dataStr, "SLH-DSA-SHA2-192F") {
		pqcTypes = append(pqcTypes, "SLH-DSA-SHA2-192F")
	}
	if strings.Contains(dataStr, "SLH-DSA-SHA2-256S") {
		pqcTypes = append(pqcTypes, "SLH-DSA-SHA2-256S")
	}
	if strings.Contains(dataStr, "SLH-DSA-SHA2-256F") {
		pqcTypes = append(pqcTypes, "SLH-DSA-SHA2-256F")
	}
	if strings.Contains(dataStr, "FALCON-512") {
		pqcTypes = append(pqcTypes, "FALCON-512")
	}
	if strings.Contains(dataStr, "FALCON-1024") {
		pqcTypes = append(pqcTypes, "FALCON-1024")
	}
	return pqcTypes
}

func detectPQCFromOID(oid string) string {
	oidMap := map[string]string{
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
		"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
		"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
		"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
		"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-128S",
		"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-128F",
		"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-192S",
		"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHA2-192F",
		"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHA2-256S",
		"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHA2-256F",
		"2.16.840.1.101.3.4.3.29": "FALCON-512",
		"2.16.840.1.101.3.4.3.30": "FALCON-1024",
	}
	return oidMap[oid]
}

func detectPQCOIDFromError(errMsg string) string {
	oidMap := map[string]string{
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
		"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
		"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
		"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
		"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-128S",
		"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-128F",
		"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-192S",
		"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHA2-192F",
		"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHA2-256S",
		"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHA2-256F",
		"2.16.840.1.101.3.4.3.29": "FALCON-512",
		"2.16.840.1.101.3.4.3.30": "FALCON-1024",
	}
	for oid, name := range oidMap {
		if strings.Contains(errMsg, oid) {
			return name
		}
	}
	return ""
}

func extractPKCS8AlgorithmOID(der []byte) string {
	var pki struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey asn1.RawValue
	}
	if _, err := asn1.Unmarshal(der, &pki); err != nil {
		return ""
	}
	return pki.Algo.Algorithm.String()
}

func getPQCBits(pqcType string) int {
	bitMap := map[string]int{
		"ML-DSA-44":         44,
		"ML-DSA-65":         65,
		"ML-DSA-87":         87,
		"ML-KEM-512":        512,
		"ML-KEM-768":        768,
		"ML-KEM-1024":       1024,
		"SLH-DSA-SHA2-128S": 128,
		"SLH-DSA-SHA2-128F": 128,
		"SLH-DSA-SHA2-192S": 192,
		"SLH-DSA-SHA2-192F": 192,
		"SLH-DSA-SHA2-256S": 256,
		"SLH-DSA-SHA2-256F": 256,
		"FALCON-512":        512,
		"FALCON-1024":       1024,
		"FN-DSA-128":        128,
		"FN-DSA-192":        192,
		"FN-DSA-256":        256,
	}
	return bitMap[pqcType]
}

var ErrEncryptedKey = fmt.Errorf("private key is encrypted, password required")

func isEncryptedPEMBlock(block *pem.Block) bool {
	if block.Type == string(certpem.TypeEncryptedKey) {
		return true
	}
	_, ok := block.Headers["DEK-Info"]
	return ok
}

func decryptKey(block *pem.Block, password string) ([]byte, error) {
	if !isEncryptedPEMBlock(block) {
		return block.Bytes, nil
	}

	if password == "" {
		return nil, ErrEncryptedKey
	}
	//nolint:staticcheck // Legacy PEM encryption (RFC 1423) is supported for compatibility with existing encrypted keys.
	decrypted, err := x509.DecryptPEMBlock(block, []byte(password))
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt key: %w", err)
	}
	return decrypted, nil
}

func parsePrivateKeyData(data []byte, filename string, password string) (*KeyInfo, error) {
	var block *pem.Block
	var encoding string

	if certpem.IsPEM(data) {
		var rest []byte
		var found bool
		for {
			block, rest = pem.Decode(data)
			if block == nil {
				break
			}
			blockType := block.Type
			if blockType == string(certpem.TypeEncryptedKey) ||
				blockType == string(certpem.TypeECPrivateKey) ||
				blockType == string(certpem.TypePrivateKey) ||
				blockType == string(certpem.TypeRSAPrivateKey) ||
				blockType == string(certpem.TypeMLKEMPrivateKey) ||
				blockType == string(certpem.TypeMLDSAPrivateKey) {
				found = true
				break
			}
			data = rest
		}
		if !found {
			return nil, fmt.Errorf("no private key found in %s", filename)
		}
		encoding = "PEM"
	} else {
		encoding = "DER"
		return parseKey(data, filename, encoding, nil)
	}

	decryptedKeyBytes, err := decryptKey(block, password)
	if err != nil {
		return nil, err
	}

	pqcTypes := detectPQCFromText(data)

	return parseKey(decryptedKeyBytes, filename, encoding, pqcTypes)
}

func ParsePrivateKey(filePath string, password ...string) (*KeyInfo, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	pwd := ""
	if len(password) > 0 {
		pwd = password[0]
	}

	info, err := parsePrivateKeyData(data, filePath, pwd)
	if err != nil {
		return nil, err
	}
	info.evaluateWeakness()
	return info, nil
}

func ParsePrivateKeyFromBytes(data []byte, filename string, password ...string) (*KeyInfo, error) {
	pwd := ""
	if len(password) > 0 {
		pwd = password[0]
	}

	info, err := parsePrivateKeyData(data, filename, pwd)
	if err != nil {
		return nil, err
	}
	info.evaluateWeakness()
	return info, nil
}

func parseKey(der []byte, filename string, encoding string, pqcTypes []string) (*KeyInfo, error) {
	info := &KeyInfo{Filename: filename, Encoding: encoding}

	key, err := x509.ParsePKCS1PrivateKey(der)
	if err == nil {
		info.KeyType = "RSA"
		info.Bits = key.N.BitLen()
		info.Algorithm = "PKCS#1 v1.5"
		info.raw = key
		return info, nil
	}

	ecKey, err := x509.ParseECPrivateKey(der)
	if err == nil {
		info.KeyType = "EC"
		info.Bits = ecKey.Curve.Params().BitSize
		info.Curve = ecKey.Curve.Params().Name
		info.Algorithm = "ECDSA"
		info.raw = ecKey
		return info, nil
	}

	pkcs8Key, err := x509.ParsePKCS8PrivateKey(der)
	if err == nil {
		switch key := pkcs8Key.(type) {
		case *rsa.PrivateKey:
			info.KeyType = "RSA"
			info.Bits = key.N.BitLen()
			info.Algorithm = "PKCS#8"
			info.raw = key
			return info, nil
		case *ecdsa.PrivateKey:
			info.KeyType = "EC"
			info.Algorithm = "PKCS#8"
			switch key.Curve {
			case elliptic.P256():
				info.Bits = 256
				info.Curve = "P-256"
			case elliptic.P384():
				info.Bits = 384
				info.Curve = "P-384"
			case elliptic.P521():
				info.Bits = 521
				info.Curve = "P-521"
			default:
				info.Bits = key.Curve.Params().BitSize
				info.Curve = key.Curve.Params().Name
			}
			info.raw = key
			return info, nil
		case *ecdh.PrivateKey:
			info.Algorithm = "ECDH"
			info.KeyType = "ECDH"
			info.Curve = fmt.Sprint(key.Curve())
			if key.Curve() == ecdh.X25519() {
				info.KeyType = "X25519"
				info.Bits = 256
			}
			info.raw = key
			return info, nil
		case ed25519.PrivateKey:
			info.KeyType = "Ed25519"
			info.Bits = 256
			info.Algorithm = "EdDSA"
			info.raw = key
			return info, nil
		default:
			typeName := fmt.Sprintf("%T", key)
			info.KeyType = typeName
			info.Algorithm = "PKCS#8"
			if isPQCCheck(typeName) {
				info.IsQuantumSafe = true
				if strings.Contains(strings.ToLower(typeName), "mlkem") {
					info.KeyType = "ML-KEM"
					info.Algorithm = "ML-KEM"
					info.Bits = 0
				} else if strings.Contains(strings.ToLower(typeName), "mldsa") {
					info.KeyType = "ML-DSA"
					info.Algorithm = "ML-DSA"
					info.Bits = 0
				} else if strings.Contains(strings.ToLower(typeName), "slhdsa") {
					info.KeyType = "SLH-DSA"
					info.Algorithm = "SLH-DSA"
					info.Bits = 0
				} else if strings.Contains(strings.ToLower(typeName), "fndsa") {
					info.KeyType = "FN-DSA"
					info.Algorithm = "FN-DSA"
					info.Bits = 0
				}
			}
			for _, pqc := range pqcTypes {
				info.IsQuantumSafe = true
				info.Bits = getPQCBits(pqc)
				if strings.HasPrefix(pqc, "ML-DSA") {
					info.KeyType = "ML-DSA"
					info.Algorithm = "ML-DSA"
				} else if strings.HasPrefix(pqc, "ML-KEM") {
					info.KeyType = "ML-KEM"
					info.Algorithm = "ML-KEM"
				} else if strings.HasPrefix(pqc, "SLH-DSA") {
					info.KeyType = "SLH-DSA"
					info.Algorithm = "SLH-DSA"
				} else if strings.HasPrefix(pqc, "FALCON") {
					info.KeyType = "FALCON"
					info.Algorithm = "FALCON"
				}
			}
			return info, nil
		}
	}

	oid := extractPKCS8AlgorithmOID(der)
	pqcType := detectPQCFromOID(oid)
	if pqcType == "" {
		pqcType = detectPQCOIDFromError(err.Error())
	}
	if pqcType != "" {
		info.Algorithm = "PKCS#8"
		applyPQCType(info, pqcType, false)
		return info, nil
	}

	if keyType, bits, algorithm := classicalKeyFromOID(oid); keyType != "" {
		info.KeyType = keyType
		info.Bits = bits
		info.Algorithm = algorithm
		return info, nil
	}

	if len(pqcTypes) > 0 {
		for _, pqc := range pqcTypes {
			applyPQCType(info, pqc, true)
		}
		return info, nil
	}

	return nil, fmt.Errorf("unrecognized private key format in %s", filename)
}

func applyPQCType(info *KeyInfo, pqcType string, setAlgorithm bool) {
	info.IsQuantumSafe = true
	info.Bits = getPQCBits(pqcType)
	var family string
	switch {
	case strings.HasPrefix(pqcType, "ML-DSA"):
		family = "ML-DSA"
	case strings.HasPrefix(pqcType, "ML-KEM"):
		family = "ML-KEM"
	case strings.HasPrefix(pqcType, "SLH-DSA"):
		family = "SLH-DSA"
	case strings.HasPrefix(pqcType, "FALCON"):
		family = "FALCON"
	default:
		return
	}
	info.KeyType = family
	if setAlgorithm {
		info.Algorithm = family
	}
}

// classicalKeyFromOID identifies non post-quantum PKCS#8 algorithms that the
// standard library cannot parse, so they are not mistaken for PQC keys.
func classicalKeyFromOID(oid string) (keyType string, bits int, algorithm string) {
	switch oid {
	case "1.3.101.110":
		return "X25519", 256, "ECDH"
	case "1.3.101.111":
		return "X448", 448, "ECDH"
	case "1.3.101.112":
		return "Ed25519", 256, "EdDSA"
	case "1.3.101.113":
		return "Ed448", 448, "EdDSA"
	default:
		return "", 0, ""
	}
}

func (k *KeyInfo) evaluateWeakness() {
	if k.KeyType == "RSA" && k.Bits < 2048 {
		k.IsWeak = true
		k.WeakReasons = append(k.WeakReasons, fmt.Sprintf("RSA key size %d is below 2048 bits", k.Bits))
	}

	if k.KeyType == "EC" && k.Bits < 256 {
		k.IsWeak = true
		k.WeakReasons = append(k.WeakReasons, fmt.Sprintf("EC curve size %d is below 256 bits", k.Bits))
	}
}

func SummarizeDirectory(dirPath string, password ...string) ([]KeySummary, error) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, err
	}

	summaries := make([]KeySummary, 0, len(entries))

	pwd := ""
	if len(password) > 0 {
		pwd = password[0]
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		filePath := filepath.Join(dirPath, entry.Name())

		key, err := ParsePrivateKey(filePath, pwd)
		if err != nil {
			continue
		}

		summaries = append(summaries, KeySummary{
			Filename:      entry.Name(),
			Encoding:      key.Encoding,
			KeyType:       key.KeyType,
			Bits:          key.Bits,
			Curve:         key.Curve,
			IsQuantumSafe: key.IsQuantumSafe,
		})
	}

	return summaries, nil
}

func SummarizeDirectoryRecursive(dirPath string, password ...string) ([]KeySummary, error) {
	summaries := make([]KeySummary, 0, 32)

	pwd := ""
	if len(password) > 0 {
		pwd = password[0]
	}

	err := filepath.WalkDir(dirPath, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if path == dirPath {
				return err
			}
			// Unreadable entries below the root are skipped.
			return nil
		}

		if entry.IsDir() {
			return nil
		}
		if path == dirPath {
			return fmt.Errorf("%s is not a directory", dirPath)
		}

		relPath, relErr := filepath.Rel(dirPath, path)
		if relErr != nil {
			relPath = path
		}

		key, err := ParsePrivateKey(path, pwd)
		if err != nil {
			return nil
		}

		summaries = append(summaries, KeySummary{
			Filename:      relPath,
			Encoding:      key.Encoding,
			KeyType:       key.KeyType,
			Bits:          key.Bits,
			Curve:         key.Curve,
			IsQuantumSafe: key.IsQuantumSafe,
		})

		return nil
	})

	if err != nil {
		return nil, err
	}

	return summaries, nil
}
