package pem

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsPEM_WithTextPrefix(t *testing.T) {
	tests := []struct {
		name     string
		filePath string
		expected bool
	}{
		{
			name:     "certificate with text prefix",
			filePath: "test_certs/with-text/ca-with-text.crt",
			expected: true,
		},
		{
			name:     "key with text prefix",
			filePath: "test_certs/with-text/ca-with-text.key",
			expected: true,
		},
		{
			name:     "standard certificate",
			filePath: "test_certs/traditional/rsa/ca-rsa2048.crt",
			expected: true,
		},
		{
			name:     "standard key",
			filePath: "test_certs/traditional/rsa/ca-rsa2048.key",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", tt.filePath))
			if err != nil {
				t.Fatalf("failed to read test file: %v", err)
			}

			result := IsPEM(data)
			if result != tt.expected {
				t.Errorf("IsPEM() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestFindBlock_WithTextPrefix(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "test_certs/with-text/ca-with-text.crt"))
	if err != nil {
		t.Fatalf("failed to read test file: %v", err)
	}

	block, found := FindBlock(data, TypeCertificate)
	if !found {
		t.Error("FindBlock() should find certificate block with text prefix")
	}
	if len(block) == 0 {
		t.Error("FindBlock() returned empty block")
	}
}

func TestFindBlock_KeyWithTextPrefix(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "test_certs/with-text/ca-with-text.key"))
	if err != nil {
		t.Fatalf("failed to read test file: %v", err)
	}

	block, found := FindBlock(data, TypePrivateKey)
	if !found {
		t.Error("FindBlock() should find private key block with text prefix")
	}
	if len(block) == 0 {
		t.Error("FindBlock() returned empty block")
	}
}

func TestFindBlocks_Bundle(t *testing.T) {
	chainDir := filepath.Join("..", "..", "test_certs", "chain")
	server, err := os.ReadFile(filepath.Join(chainDir, "server.crt"))
	if err != nil {
		t.Fatalf("failed to read server certificate: %v", err)
	}
	intermediate, err := os.ReadFile(filepath.Join(chainDir, "intermediate-ca.crt"))
	if err != nil {
		t.Fatalf("failed to read intermediate certificate: %v", err)
	}
	key, err := os.ReadFile(filepath.Join(chainDir, "server.key"))
	if err != nil {
		t.Fatalf("failed to read server key: %v", err)
	}

	tests := []struct {
		name     string
		data     []byte
		types    []BlockType
		expected int
	}{
		{"single certificate", server, []BlockType{TypeCertificate}, 1},
		{"certificate bundle", append(append([]byte{}, server...), intermediate...), []BlockType{TypeCertificate}, 2},
		{"bundle with key ignores key", append(append(append([]byte{}, server...), key...), intermediate...), []BlockType{TypeCertificate}, 2},
		{"no matching type", server, []BlockType{TypePublicKey}, 0},
		{"not PEM", []byte("plain text"), []BlockType{TypeCertificate}, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := len(FindBlocks(tt.data, tt.types...)); got != tt.expected {
				t.Errorf("expected %d blocks, got %d", tt.expected, got)
			}
		})
	}
}
