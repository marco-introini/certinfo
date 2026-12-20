package certificate

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/marco-introini/certinfo/internal/fsutil"
)

const daysUntilExpiring = 30

func getCertStatus(notAfter time.Time) string {
	now := time.Now()
	if now.After(notAfter) {
		return "expired"
	}
	if notAfter.Before(now.AddDate(0, 0, daysUntilExpiring)) {
		return "expiring soon"
	}
	return "valid"
}

type CertificateSummary struct {
	Filename      string
	Encoding      string
	CommonName    string
	Issuer        string
	Status        string
	IsQuantumSafe bool
	PQCTypes      []string
}

func (c *CertificateInfo) Status() string {
	return getCertStatus(c.NotAfter)
}

func SummarizeDirectory(dirPath string) ([]CertificateSummary, error) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, err
	}

	summaries := make([]CertificateSummary, 0, len(entries))

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		filePath := filepath.Join(dirPath, entry.Name())
		if !fsutil.IsScannableFile(filePath) {
			continue
		}

		cert, err := ParseCertificate(filePath)
		if err != nil {
			continue
		}

		summary := CertificateSummary{
			Filename:      entry.Name(),
			Encoding:      cert.Encoding,
			CommonName:    cert.CommonName,
			Issuer:        cert.Issuer,
			Status:        getCertStatus(cert.NotAfter),
			IsQuantumSafe: cert.IsQuantumSafe,
			PQCTypes:      cert.PQCTypes,
		}

		summaries = append(summaries, summary)
	}

	return summaries, nil
}

func SummarizeDirectoryRecursive(dirPath string) ([]CertificateSummary, error) {
	summaries := make([]CertificateSummary, 0, 32)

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

		if !fsutil.IsScannableFile(path) {
			return nil
		}

		relPath, relErr := filepath.Rel(dirPath, path)
		if relErr != nil {
			relPath = path
		}

		cert, err := ParseCertificate(path)
		if err != nil {
			return nil
		}

		summary := CertificateSummary{
			Filename:      relPath,
			Encoding:      cert.Encoding,
			CommonName:    cert.CommonName,
			Issuer:        cert.Issuer,
			Status:        getCertStatus(cert.NotAfter),
			IsQuantumSafe: cert.IsQuantumSafe,
			PQCTypes:      cert.PQCTypes,
		}

		summaries = append(summaries, summary)

		return nil
	})

	if err != nil {
		return nil, err
	}

	return summaries, nil
}
