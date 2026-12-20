//go:build unix

package fsutil_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marco-introini/certinfo/internal/fsutil"
)

func TestIsScannableFile(t *testing.T) {
	dir := t.TempDir()
	cert, err := os.ReadFile(filepath.Join("..", "..", "test_certs", "chain", "server.crt"))
	require.NoError(t, err)

	regular := filepath.Join(dir, "server.crt")
	require.NoError(t, os.WriteFile(regular, cert, 0600))

	link := filepath.Join(dir, "link.crt")
	require.NoError(t, os.Symlink(regular, link))

	brokenLink := filepath.Join(dir, "broken.crt")
	require.NoError(t, os.Symlink(filepath.Join(dir, "missing"), brokenLink))

	fifo := filepath.Join(dir, "pipe")
	require.NoError(t, syscall.Mkfifo(fifo, 0600))

	atLimit := filepath.Join(dir, "at-limit.bin")
	require.NoError(t, os.WriteFile(atLimit, nil, 0600))
	require.NoError(t, os.Truncate(atLimit, fsutil.MaxScanFileSize))

	tooLarge := filepath.Join(dir, "large.bin")
	require.NoError(t, os.WriteFile(tooLarge, nil, 0600))
	require.NoError(t, os.Truncate(tooLarge, fsutil.MaxScanFileSize+1))

	tests := []struct {
		name     string
		path     string
		expected bool
	}{
		{"regular file", regular, true},
		{"symlink to regular file", link, true},
		{"file at size limit", atLimit, true},
		{"directory", dir, false},
		{"broken symlink", brokenLink, false},
		{"named pipe", fifo, false},
		{"file over size limit", tooLarge, false},
		{"missing file", filepath.Join(dir, "missing"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, fsutil.IsScannableFile(tt.path))
		})
	}
}
