package certificate

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCertificateInfoStatus(t *testing.T) {
	tests := []struct {
		name     string
		notAfter time.Time
		expected string
	}{
		{name: "valid", notAfter: time.Now().Add(90 * 24 * time.Hour), expected: "valid"},
		{name: "expiring soon", notAfter: time.Now().Add(7 * 24 * time.Hour), expected: "expiring soon"},
		{name: "expired", notAfter: time.Now().Add(-48 * time.Hour), expected: "expired"},
		{name: "expired less than a day ago", notAfter: time.Now().Add(-time.Hour), expected: "expired"},
		{name: "expires within the hour", notAfter: time.Now().Add(time.Hour), expected: "expiring soon"},
		{name: "expires in 29 days", notAfter: time.Now().AddDate(0, 0, 29), expected: "expiring soon"},
		{name: "expires in 31 days", notAfter: time.Now().AddDate(0, 0, 31), expected: "valid"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := &CertificateInfo{NotAfter: tt.notAfter}
			assert.Equal(t, tt.expected, cert.Status())
		})
	}
}

func TestSummarizeDirectory(t *testing.T) {
	dirPath := filepath.Join("..", "..", "test_certs", "traditional", "rsa")
	summaries, err := SummarizeDirectory(dirPath)
	require.NoError(t, err, "failed to summarize directory")
	assert.NotEmpty(t, summaries, "expected at least one certificate summary")

	foundValid := false
	foundExpired := false
	for _, s := range summaries {
		if s.Status == "valid" {
			foundValid = true
		}
		if s.Status == "expired" {
			foundExpired = true
		}
	}
	assert.True(t, foundValid, "expected at least one valid certificate")
	assert.False(t, foundExpired, "did not expect expired certificate in RSA directory")
}

func TestSummarizeDirectoryExpired(t *testing.T) {
	dirPath := filepath.Join("..", "..", "test_certs", "expired")
	summaries, err := SummarizeDirectory(dirPath)
	require.NoError(t, err, "failed to summarize expired directory")
	assert.NotEmpty(t, summaries, "expected at least one certificate summary")

	for _, s := range summaries {
		assert.NotEqual(t, "valid", s.Status, "did not expect valid status for expired certificate")
	}
}

func TestSummarizeDirectoryRecursive(t *testing.T) {
	dirPath := filepath.Join("..", "..", "test_certs")
	summaries, err := SummarizeDirectoryRecursive(dirPath)
	require.NoError(t, err, "failed to summarize directory recursively")
	assert.GreaterOrEqual(t, len(summaries), 10, "expected many certificates")
}

func TestSummarizeDirectoryNotFound(t *testing.T) {
	_, err := SummarizeDirectory("/nonexistent/path")
	assert.Error(t, err, "expected error for non-existent directory")
}

func TestSummarizeECDSA(t *testing.T) {
	dirPath := filepath.Join("..", "..", "test_certs", "traditional", "ecdsa")
	summaries, err := SummarizeDirectory(dirPath)
	require.NoError(t, err, "failed to summarize ECDSA directory")
	assert.NotEmpty(t, summaries, "expected at least one ECDSA certificate")
}

func TestSummarizeCertificateChain(t *testing.T) {
	dirPath := filepath.Join("..", "..", "test_certs", "chain")
	summaries, err := SummarizeDirectory(dirPath)
	require.NoError(t, err, "failed to summarize chain directory")
	assert.GreaterOrEqual(t, len(summaries), 3, "expected at least 3 certificates in chain")
}

func TestSummarizeDirectoryEmpty(t *testing.T) {
	emptyDir := t.TempDir()
	summaries, err := SummarizeDirectory(emptyDir)
	require.NoError(t, err, "failed to summarize empty directory")
	assert.Empty(t, summaries, "expected no summaries for empty directory")
}

func TestSummarizeDirectoryWithInvalidFiles(t *testing.T) {
	dirPath := t.TempDir()

	validCert := filepath.Join("..", "..", "test_certs", "traditional", "rsa", "server-rsa2048.crt")
	data, err := os.ReadFile(validCert)
	require.NoError(t, err)
	err = os.WriteFile(filepath.Join(dirPath, "valid.crt"), data, 0644)
	require.NoError(t, err)

	err = os.WriteFile(filepath.Join(dirPath, "invalid.crt"), []byte("not a certificate"), 0644)
	require.NoError(t, err)

	err = os.WriteFile(filepath.Join(dirPath, "empty.txt"), []byte{}, 0644)
	require.NoError(t, err)

	summaries, err := SummarizeDirectory(dirPath)
	require.NoError(t, err, "failed to summarize directory with invalid files")

	assert.Equal(t, 1, len(summaries), "expected only 1 valid certificate summary")
	assert.Equal(t, "valid.crt", summaries[0].Filename)
}

func TestSummarizeDirectoryRecursive_InvalidRoot(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{"nonexistent directory", filepath.Join(t.TempDir(), "missing")},
		{"file instead of directory", getTestCertPath("chain/server.crt")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			summaries, err := SummarizeDirectoryRecursive(tt.path)
			assert.Error(t, err)
			assert.Nil(t, summaries)
		})
	}
}

func TestSummarizeDirectoryRecursive_SkipsUnreadableSubdirectory(t *testing.T) {
	root := t.TempDir()
	data, err := os.ReadFile(getTestCertPath("chain/server.crt"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, "server.crt"), data, 0600))

	locked := filepath.Join(root, "locked")
	require.NoError(t, os.Mkdir(locked, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(locked, "hidden.crt"), data, 0600))
	require.NoError(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0700) })
	if _, err := os.ReadDir(locked); err == nil {
		t.Skip("running with privileges that ignore directory permissions")
	}

	summaries, err := SummarizeDirectoryRecursive(root)
	require.NoError(t, err)
	require.Len(t, summaries, 1)
	assert.Equal(t, "server.crt", summaries[0].Filename)
}
