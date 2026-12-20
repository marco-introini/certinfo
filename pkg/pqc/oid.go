package pqc

import "regexp"

// Algorithm identifies a post-quantum parameter set registered by NIST.
type Algorithm struct {
	Name   string
	Family string
}

// NIST CSOR OIDs (2.16.840.1.101.3.4.3.x signatures, 2.16.840.1.101.3.4.4.x KEMs).
// FN-DSA (FIPS 206) has no assigned OID yet.
var algorithmsByOID = map[string]Algorithm{
	"2.16.840.1.101.3.4.3.17": {"ML-DSA-44", "ML-DSA"},
	"2.16.840.1.101.3.4.3.18": {"ML-DSA-65", "ML-DSA"},
	"2.16.840.1.101.3.4.3.19": {"ML-DSA-87", "ML-DSA"},
	"2.16.840.1.101.3.4.3.20": {"SLH-DSA-SHA2-128S", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.21": {"SLH-DSA-SHA2-128F", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.22": {"SLH-DSA-SHA2-192S", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.23": {"SLH-DSA-SHA2-192F", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.24": {"SLH-DSA-SHA2-256S", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.25": {"SLH-DSA-SHA2-256F", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.26": {"SLH-DSA-SHAKE-128S", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.27": {"SLH-DSA-SHAKE-128F", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.28": {"SLH-DSA-SHAKE-192S", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.29": {"SLH-DSA-SHAKE-192F", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.30": {"SLH-DSA-SHAKE-256S", "SLH-DSA"},
	"2.16.840.1.101.3.4.3.31": {"SLH-DSA-SHAKE-256F", "SLH-DSA"},
	"2.16.840.1.101.3.4.4.1":  {"ML-KEM-512", "ML-KEM"},
	"2.16.840.1.101.3.4.4.2":  {"ML-KEM-768", "ML-KEM"},
	"2.16.840.1.101.3.4.4.3":  {"ML-KEM-1024", "ML-KEM"},
}

var oidPattern = regexp.MustCompile(`\d+(?:\.\d+)+`)

// FromOID returns the post-quantum algorithm registered under oid.
func FromOID(oid string) (Algorithm, bool) {
	alg, ok := algorithmsByOID[oid]
	return alg, ok
}

// FromText returns the first post-quantum algorithm whose OID appears as a
// whole token in text, such as a parser error message.
func FromText(text string) (Algorithm, bool) {
	for _, oid := range oidPattern.FindAllString(text, -1) {
		if alg, ok := algorithmsByOID[oid]; ok {
			return alg, true
		}
	}
	return Algorithm{}, false
}
