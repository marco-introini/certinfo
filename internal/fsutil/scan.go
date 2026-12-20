package fsutil

import "os"

// MaxScanFileSize bounds the files read during directory scans; certificate
// and key files are far smaller, and large bundles stay well below it.
const MaxScanFileSize = 16 << 20

// IsScannableFile reports whether path, following symlinks, is a regular
// file small enough to be read during a directory scan. Devices, FIFOs and
// sockets are rejected because reading them can block indefinitely.
func IsScannableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular() && info.Size() <= MaxScanFileSize
}
