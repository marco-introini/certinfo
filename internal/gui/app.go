package gui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
)

func Run() {
	application := app.NewWithID("com.github.marco-introini.certinfo")
	window := application.NewWindow("Certinfo")
	window.Resize(fyne.NewSize(1200, 800))
	window.SetContent(newAppView(window).tabs)
	window.ShowAndRun()
}

type appView struct {
	tabs           *container.AppTabs
	certificateTab *container.TabItem
	certificate    *certificateView
	directory      *directoryView
}

func newAppView(window fyne.Window) *appView {
	view := &appView{}
	view.certificate = newCertificateView(window)
	view.certificateTab = container.NewTabItemWithIcon(
		"Certificate",
		theme.DocumentIcon(),
		view.certificate.content,
	)
	view.directory = newDirectoryView(window, func(path string) {
		view.tabs.Select(view.certificateTab)
		view.certificate.load(path)
	})

	view.tabs = container.NewAppTabs(
		view.certificateTab,
		container.NewTabItemWithIcon("Directory", theme.FolderOpenIcon(), view.directory.content),
	)
	return view
}
