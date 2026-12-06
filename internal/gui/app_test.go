package gui

import (
	"testing"
	"time"

	fyneTest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/marco-introini/certinfo/pkg/certificate"
)

func TestNewAppView(t *testing.T) {
	application := fyneTest.NewApp()
	defer application.Quit()
	window := application.NewWindow("Test")
	defer window.Close()

	view := newAppView(window)

	require.Len(t, view.tabs.Items, 2)
	assert.Equal(t, view.certificateTab, view.tabs.Selected())
	assert.Equal(t, "Certificate", view.tabs.Items[0].Text)
	assert.Equal(t, "Directory", view.tabs.Items[1].Text)
	assert.Equal(t, allStatuses, view.directory.statusFilter.Selected)
	assert.False(t, view.directory.recursiveCheck.Checked)
	assert.True(t, view.certificate.details.placeholder.Visible())
	assert.False(t, view.certificate.details.scroll.Visible())
}

func TestCertificateDetailsSetCertificate(t *testing.T) {
	application := fyneTest.NewApp()
	defer application.Quit()

	details := newCertificateDetails()
	cert := &certificate.CertificateInfo{
		Filename:   "server.pem",
		CommonName: "example.com",
		NotAfter:   time.Now().Add(90 * 24 * time.Hour),
	}
	details.setCertificate(cert)

	assert.False(t, details.placeholder.Visible())
	assert.True(t, details.scroll.Visible())
	assert.Equal(t, "example.com", details.values["Common Name"].Text)
	assert.Equal(t, "VALID", details.values["Status"].Text)
	assert.Equal(t, widget.SuccessImportance, details.values["Status"].Importance)

	details.clear("No certificate")
	assert.True(t, details.placeholder.Visible())
	assert.False(t, details.scroll.Visible())
	assert.Equal(t, "No certificate", details.placeholder.Text)
}

func TestDirectoryViewFilters(t *testing.T) {
	application := fyneTest.NewApp()
	defer application.Quit()
	window := application.NewWindow("Test")
	defer window.Close()

	view := newDirectoryView(window, func(string) {})
	view.directoryPath = "/certs"
	view.summaries = []certificate.CertificateSummary{
		{Filename: "server.pem", CommonName: "example.com", Status: "valid"},
		{Filename: "expired.crt", CommonName: "old.example.com", Status: "expired"},
	}

	view.searchEntry.SetText("SERVER")
	rows, columns := view.table.Length()
	assert.Equal(t, 1, rows)
	assert.Equal(t, len(directoryHeaders), columns)
	assert.Equal(t, "1 of 2 certificates shown", view.summaryLabel.Text)

	cell := view.table.CreateCell().(*widget.Label)
	view.table.UpdateCell(widget.TableCellID{Row: 0, Col: 0}, cell)
	assert.Equal(t, "server.pem", cell.Text)

	view.statusFilter.SetSelected("Expired")
	rows, _ = view.table.Length()
	assert.Zero(t, rows)
	assert.Equal(t, "0 of 2 certificates shown", view.summaryLabel.Text)
}
