package gui

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/marco-introini/certinfo/pkg/certificate"
)

type certificateView struct {
	window      fyne.Window
	content     *fyne.Container
	openButton  *widget.Button
	pathLabel   *widget.Label
	activity    *widget.Activity
	details     *certificateDetails
	lastRequest uint64
}

func newCertificateView(window fyne.Window) *certificateView {
	view := &certificateView{
		window:    window,
		pathLabel: widget.NewLabel("No certificate selected"),
		activity:  widget.NewActivity(),
		details:   newCertificateDetails(),
	}
	view.pathLabel.Truncation = fyne.TextTruncateEllipsis
	view.openButton = widget.NewButtonWithIcon("Open certificate…", theme.FolderOpenIcon(), view.chooseFile)

	controls := container.NewHBox(view.openButton, view.activity)
	header := container.NewBorder(nil, nil, controls, nil, view.pathLabel)
	view.content = container.NewBorder(
		container.NewPadded(header),
		nil,
		nil,
		nil,
		container.NewPadded(view.details.content),
	)
	return view
}

func (v *certificateView) chooseFile() {
	dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			if reader != nil {
				_ = reader.Close()
			}
			dialog.ShowError(fmt.Errorf("open certificate: %w", err), v.window)
			return
		}
		if reader == nil {
			return
		}

		path := reader.URI().Path()
		if err := reader.Close(); err != nil {
			dialog.ShowError(fmt.Errorf("close certificate: %w", err), v.window)
			return
		}
		v.load(path)
	}, v.window)
}

func (v *certificateView) load(path string) {
	v.lastRequest++
	request := v.lastRequest
	v.openButton.Disable()
	v.activity.Start()
	v.pathLabel.SetText(path)
	v.details.clear("Loading certificate…")

	go func() {
		cert, err := certificate.ParseCertificate(path)
		fyne.Do(func() {
			if request != v.lastRequest {
				return
			}

			v.activity.Stop()
			v.openButton.Enable()
			if err != nil {
				v.details.clear("The selected file could not be parsed as a certificate.")
				dialog.ShowError(fmt.Errorf("parse %s: %w", path, err), v.window)
				return
			}

			v.details.setCertificate(cert)
		})
	}()
}
