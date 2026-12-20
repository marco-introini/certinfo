package oid

import "regexp"

// Algorithm describes a public key or signature algorithm identified by OID
// that crypto/x509 cannot parse (or, for ML-DSA, may not name).
type Algorithm struct {
	Name        string
	Family      string
	Bits        int
	QuantumSafe bool
}

// Classical algorithms: RFC 8410. Post-quantum algorithms: NIST CSOR
// (2.16.840.1.101.3.4.3.x signatures, 2.16.840.1.101.3.4.4.x KEMs), checked
// against keys generated with OpenSSL 4.1. FN-DSA (FIPS 206) has no
// assigned OID yet.
var algorithms = map[string]Algorithm{
	"1.3.101.110": {Name: "X25519", Family: "ECDH", Bits: 256},
	"1.3.101.111": {Name: "X448", Family: "ECDH", Bits: 448},
	"1.3.101.112": {Name: "Ed25519", Family: "EdDSA", Bits: 256},
	"1.3.101.113": {Name: "Ed448", Family: "EdDSA", Bits: 448},

	"2.16.840.1.101.3.4.3.17": pq("ML-DSA-44", "ML-DSA"),
	"2.16.840.1.101.3.4.3.18": pq("ML-DSA-65", "ML-DSA"),
	"2.16.840.1.101.3.4.3.19": pq("ML-DSA-87", "ML-DSA"),
	"2.16.840.1.101.3.4.3.20": pq("SLH-DSA-SHA2-128S", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.21": pq("SLH-DSA-SHA2-128F", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.22": pq("SLH-DSA-SHA2-192S", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.23": pq("SLH-DSA-SHA2-192F", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.24": pq("SLH-DSA-SHA2-256S", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.25": pq("SLH-DSA-SHA2-256F", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.26": pq("SLH-DSA-SHAKE-128S", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.27": pq("SLH-DSA-SHAKE-128F", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.28": pq("SLH-DSA-SHAKE-192S", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.29": pq("SLH-DSA-SHAKE-192F", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.30": pq("SLH-DSA-SHAKE-256S", "SLH-DSA"),
	"2.16.840.1.101.3.4.3.31": pq("SLH-DSA-SHAKE-256F", "SLH-DSA"),
	"2.16.840.1.101.3.4.4.1":  pq("ML-KEM-512", "ML-KEM"),
	"2.16.840.1.101.3.4.4.2":  pq("ML-KEM-768", "ML-KEM"),
	"2.16.840.1.101.3.4.4.3":  pq("ML-KEM-1024", "ML-KEM"),
}

func pq(name, family string) Algorithm {
	return Algorithm{Name: name, Family: family, QuantumSafe: true}
}

var oidPattern = regexp.MustCompile(`\d+(?:\.\d+)+`)

// Lookup returns the algorithm registered under oid.
func Lookup(oid string) (Algorithm, bool) {
	alg, ok := algorithms[oid]
	return alg, ok
}

// LookupInText returns the first registered algorithm whose OID appears as
// a whole token in text, such as a parser error message.
func LookupInText(text string) (Algorithm, bool) {
	for _, oid := range oidPattern.FindAllString(text, -1) {
		if alg, ok := algorithms[oid]; ok {
			return alg, true
		}
	}
	return Algorithm{}, false
}
