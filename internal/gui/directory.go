package gui

import (
	"fmt"
	"path/filepath"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/marco-introini/certinfo/pkg/certificate"
)

const allStatuses = "All statuses"

var (
	directoryHeaders = []string{"File", "Common Name", "Issuer", "Status", "Encoding", "Quantum Safe", "PQC Types"}
	statusFilters    = []string{allStatuses, "Valid", "Expiring soon", "Expired"}
)

type directoryView struct {
	window         fyne.Window
	content        *fyne.Container
	chooseButton   *widget.Button
	pathLabel      *widget.Label
	searchEntry    *widget.Entry
	statusFilter   *widget.Select
	recursiveCheck *widget.Check
	summaryLabel   *widget.Label
	activity       *widget.Activity
	table          *widget.Table
	summaries      []certificate.CertificateSummary
	filtered       []certificate.CertificateSummary
	directoryPath  string
	scanning       bool
	lastRequest    uint64
	onCertificate  func(string)
}

func newDirectoryView(window fyne.Window, onCertificate func(string)) *directoryView {
	view := &directoryView{
		window:         window,
		pathLabel:      widget.NewLabel("No directory selected"),
		searchEntry:    widget.NewEntry(),
		statusFilter:   widget.NewSelect(statusFilters, nil),
		recursiveCheck: widget.NewCheck("Include subdirectories", nil),
		summaryLabel:   widget.NewLabel("Choose a directory to begin."),
		activity:       widget.NewActivity(),
		onCertificate:  onCertificate,
	}
	view.pathLabel.Truncation = fyne.TextTruncateEllipsis
	view.searchEntry.SetPlaceHolder("Filter by file, common name or issuer…")
	view.statusFilter.SetSelected(allStatuses)

	view.table = widget.NewTableWithHeaders(
		func() (int, int) {
			return len(view.filtered), len(directoryHeaders)
		},
		func() fyne.CanvasObject {
			label := widget.NewLabel("template")
			label.Truncation = fyne.TextTruncateEllipsis
			return label
		},
		func(id widget.TableCellID, object fyne.CanvasObject) {
			label := object.(*widget.Label)
			if id.Row < 0 || id.Row >= len(view.filtered) || id.Col < 0 || id.Col >= len(directoryHeaders) {
				label.Importance = widget.MediumImportance
				label.SetText("")
				return
			}

			summary := view.filtered[id.Row]
			values := []string{
				detailValue(summary.Filename),
				detailValue(summary.CommonName),
				detailValue(summary.Issuer),
				detailValue(summary.Status),
				detailValue(summary.Encoding),
				formatYesNo(summary.IsQuantumSafe),
				detailListInline(summary.PQCTypes),
			}
			label.Importance = widget.MediumImportance
			label.SetText(values[id.Col])
			if id.Col == 3 {
				setStatusImportance(label, summary.Status)
			}
		},
	)
	view.table.ShowHeaderColumn = false
	view.table.CreateHeader = func() fyne.CanvasObject {
		return widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	}
	view.table.UpdateHeader = func(id widget.TableCellID, object fyne.CanvasObject) {
		label := object.(*widget.Label)
		if id.Col < 0 || id.Col >= len(directoryHeaders) {
			label.SetText("")
			return
		}
		label.SetText(directoryHeaders[id.Col])
	}
	view.table.OnSelected = func(id widget.TableCellID) {
		if id.Row < 0 || id.Row >= len(view.filtered) {
			return
		}
		summary := view.filtered[id.Row]
		view.table.UnselectAll()
		view.onCertificate(filepath.Join(view.directoryPath, summary.Filename))
	}
	for column, width := range []float32{240, 180, 220, 125, 90, 115, 160} {
		view.table.SetColumnWidth(column, width)
	}

	view.chooseButton = widget.NewButtonWithIcon("Choose directory…", theme.FolderOpenIcon(), view.chooseDirectory)
	view.searchEntry.OnChanged = func(string) {
		view.applyFilters()
	}
	view.statusFilter.OnChanged = func(string) {
		view.applyFilters()
	}
	view.recursiveCheck.OnChanged = func(bool) {
		if view.directoryPath != "" {
			view.scan(view.directoryPath)
		}
	}

	chooseRow := container.NewBorder(
		nil,
		nil,
		container.NewHBox(view.chooseButton, view.activity),
		view.recursiveCheck,
		view.pathLabel,
	)
	filters := container.NewGridWithColumns(2, view.searchEntry, view.statusFilter)
	header := container.NewVBox(
		container.NewPadded(chooseRow),
		container.NewPadded(filters),
		widget.NewSeparator(),
	)
	view.content = container.NewBorder(
		header,
		container.NewPadded(view.summaryLabel),
		nil,
		nil,
		container.NewPadded(view.table),
	)
	return view
}

func (v *directoryView) chooseDirectory() {
	dialog.ShowFolderOpen(func(folder fyne.ListableURI, err error) {
		if err != nil {
			dialog.ShowError(fmt.Errorf("open directory: %w", err), v.window)
			return
		}
		if folder == nil {
			return
		}
		v.scan(folder.Path())
	}, v.window)
}

func (v *directoryView) scan(path string) {
	v.lastRequest++
	request := v.lastRequest
	v.directoryPath = path
	v.scanning = true
	v.chooseButton.Disable()
	v.activity.Start()
	v.pathLabel.SetText(path)
	v.summaryLabel.SetText("Scanning…")
	v.summaries = nil
	v.filtered = nil
	v.table.UnselectAll()
	v.table.Refresh()
	recursive := v.recursiveCheck.Checked

	go func() {
		var summaries []certificate.CertificateSummary
		var err error
		if recursive {
			summaries, err = certificate.SummarizeDirectoryRecursive(path)
		} else {
			summaries, err = certificate.SummarizeDirectory(path)
		}

		fyne.Do(func() {
			if request != v.lastRequest {
				return
			}

			v.scanning = false
			v.activity.Stop()
			v.chooseButton.Enable()
			if err != nil {
				v.applyFilters()
				v.summaryLabel.SetText("Scan failed.")
				dialog.ShowError(fmt.Errorf("scan %s: %w", path, err), v.window)
				return
			}

			v.summaries = summaries
			v.applyFilters()
		})
	}()
}

func (v *directoryView) applyFilters() {
	v.filtered = filterSummaries(v.summaries, v.searchEntry.Text, v.statusFilter.Selected)
	v.table.UnselectAll()
	v.table.Refresh()

	switch {
	case v.scanning:
		v.summaryLabel.SetText("Scanning…")
	case v.directoryPath == "":
		v.summaryLabel.SetText("Choose a directory to begin.")
	case len(v.summaries) == 0:
		v.summaryLabel.SetText("No certificates found.")
	default:
		v.summaryLabel.SetText(fmt.Sprintf("%d of %d certificates shown", len(v.filtered), len(v.summaries)))
	}
}

func filterSummaries(summaries []certificate.CertificateSummary, query, status string) []certificate.CertificateSummary {
	query = strings.ToLower(strings.TrimSpace(query))
	filterByStatus := status != "" && !strings.EqualFold(status, allStatuses)
	filtered := make([]certificate.CertificateSummary, 0, len(summaries))

	for _, summary := range summaries {
		if filterByStatus && !strings.EqualFold(summary.Status, status) {
			continue
		}
		if query != "" &&
			!strings.Contains(strings.ToLower(summary.Filename), query) &&
			!strings.Contains(strings.ToLower(summary.CommonName), query) &&
			!strings.Contains(strings.ToLower(summary.Issuer), query) {
			continue
		}
		filtered = append(filtered, summary)
	}
	return filtered
}

func detailListInline(values []string) string {
	if len(values) == 0 {
		return emptyDetailValue
	}
	return strings.Join(values, ", ")
}
