package cmd

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadPasswordLine(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
		wantErr  bool
	}{
		{"unix newline", "s3cret pass\n", "s3cret pass", false},
		{"windows newline", "s3cret pass\r\n", "s3cret pass", false},
		{"no trailing newline", "s3cret", "s3cret", false},
		{"only first line is used", "first\nsecond\n", "first", false},
		{"empty line is an empty password", "\n", "", false},
		{"no input", "", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			password, err := readPasswordLine(strings.NewReader(tt.input))
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expected, password)
		})
	}
}
