package utils_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/marco-introini/certinfo/pkg/utils"
)

// Captured right after the utils package init ran.
var colorsEnabledAtInit = utils.ColorsEnabled

func TestColorsDisabledAtInitWhenNotTerminal(t *testing.T) {
	assert.False(t, colorsEnabledAtInit, "colors must not be enabled when stdout is not a terminal")
}

// Under `go test` stdout is not a terminal, so colors must stay disabled
// regardless of TERM; NO_COLOR must disable them in any case.
func TestEnableColors_NonTerminal(t *testing.T) {
	tests := []struct {
		name    string
		term    string
		noColor bool
	}{
		{"TERM set, no NO_COLOR", "xterm-256color", false},
		{"TERM set, NO_COLOR set", "xterm-256color", true},
		{"TERM empty", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TERM", tt.term)
			if tt.noColor {
				t.Setenv("NO_COLOR", "1")
			} else {
				t.Setenv("NO_COLOR", "")
				_ = os.Unsetenv("NO_COLOR")
			}
			t.Cleanup(utils.DisableColors)

			utils.ColorsEnabled = true
			utils.EnableColors()
			assert.False(t, utils.ColorsEnabled)
			assert.Equal(t, "valid", utils.Color("valid", utils.ColorGreen))
		})
	}
}
