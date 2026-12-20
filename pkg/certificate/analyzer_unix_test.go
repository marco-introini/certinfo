//go:build unix

package certificate

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSummarizeDirectory_SpecialFiles(t *testing.T) {
	dir := t.TempDir()
	cert, err := os.ReadFile(getTestCertPath("chain/server.crt"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "server.crt"), cert, 0600))
	rootCA, err := filepath.Abs(getTestCertPath("chain/root-ca.crt"))
	require.NoError(t, err)
	require.NoError(t, os.Symlink(rootCA, filepath.Join(dir, "root-link.crt")))
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "pipe"), 0600))

	tests := []struct {
		name      string
		summarize func(string) ([]CertificateSummary, error)
	}{
		{"non-recursive", SummarizeDirectory},
		{"recursive", SummarizeDirectoryRecursive},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			type result struct {
				summaries []CertificateSummary
				err       error
			}
			done := make(chan result, 1)
			go func() {
				summaries, err := tt.summarize(dir)
				done <- result{summaries, err}
			}()

			select {
			case res := <-done:
				require.NoError(t, res.err)
				var names []string
				for _, s := range res.summaries {
					names = append(names, s.Filename)
				}
				assert.ElementsMatch(t, []string{"server.crt", "root-link.crt"}, names)
			case <-time.After(5 * time.Second):
				t.Fatal("directory scan blocked on a named pipe")
			}
		})
	}
}
