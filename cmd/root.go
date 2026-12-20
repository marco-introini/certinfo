package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/marco-introini/certinfo/pkg/utils"
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "certinfo",
	Short: "Analyze certificates and private keys",
	Long:  `A CLI tool to analyze X.509 certificates and private keys (RSA, ECDSA, Ed25519, PQC)`,
}

var format string
var recursive bool
var noColor bool

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

// csvAnnotation marks commands whose output supports the CSV format.
const csvAnnotation = "csv"

func validateFormat(cmd *cobra.Command) error {
	format = strings.ToLower(format)
	switch utils.OutputFormat(format) {
	case utils.FormatTable, utils.FormatJSON:
		return nil
	case utils.FormatCSV:
		if cmd.Annotations[csvAnnotation] == "true" {
			return nil
		}
		return fmt.Errorf("format %q is not supported by the %s command (supported: table, json)", format, cmd.Name())
	default:
		return fmt.Errorf("invalid format %q (supported: table, json, csv)", format)
	}
}

func init() {
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	rootCmd.PersistentFlags().StringVarP(&format, "format", "f", "table", "Output format (table, json; csv for dir and keydir)")
	rootCmd.PersistentFlags().BoolVarP(&recursive, "recursive", "r", false, "Search recursively")
	rootCmd.PersistentFlags().BoolVarP(&noColor, "no-color", "c", false, "Disable color output")
	rootCmd.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if noColor {
			utils.DisableColors()
		}
		return validateFormat(cmd)
	}
}
