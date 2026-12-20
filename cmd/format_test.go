package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidateFormat(t *testing.T) {
	tests := []struct {
		name     string
		command  string
		format   string
		wantErr  bool
		expected string
	}{
		{"table on cert", "cert", "table", false, "table"},
		{"json on cert", "cert", "json", false, "json"},
		{"uppercase json is normalized", "cert", "JSON", false, "json"},
		{"csv on dir", "dir", "csv", false, "csv"},
		{"csv on keydir", "keydir", "csv", false, "csv"},
		{"csv on cert is rejected", "cert", "csv", true, ""},
		{"csv on p12 is rejected", "p12", "csv", true, ""},
		{"unknown format", "dir", "xml", true, ""},
		{"empty format", "cert", "", true, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd, _, err := rootCmd.Find([]string{tt.command})
			if !assert.NoError(t, err) {
				return
			}
			saved := format
			t.Cleanup(func() { format = saved })

			format = tt.format
			err = validateFormat(cmd)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.expected, format)
		})
	}
}
