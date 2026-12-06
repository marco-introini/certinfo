package gui

import (
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"github.com/marco-introini/certinfo/pkg/certificate"
)

const emptyDetailValue = "—"

var detailFieldNames = []string{
	"File",
	"Encoding",
	"Status",
	"Common Name",
	"Subject",
	"Issuer",
	"Valid From",
	"Valid Until",
	"Signature Algorithm",
	"Public Key",
	"Serial Number",
	"Certificate Authority",
	"Subject Alternative Names",
	"Key Usage",
	"Extended Key Usage",
	"Subject Key ID",
	"Authority Key ID",
	"CRL Distribution Points",
	"OCSP Servers",
	"Certificate Policies",
	"Quantum Safe",
	"PQC Types",
	"Weak",
	"Weak Reasons",
}

type detailRow struct {
	name  string
	value string
}

type certificateDetails struct {
	content     *fyne.Container
	placeholder *widget.Label
	scroll      *container.Scroll
	values      map[string]*widget.Label
}

func newCertificateDetails() *certificateDetails {
	details := &certificateDetails{
		placeholder: widget.NewLabel("Open a PEM or DER certificate to inspect it."),
		values:      make(map[string]*widget.Label, len(detailFieldNames)),
	}
	details.placeholder.Alignment = fyne.TextAlignCenter
	details.placeholder.Wrapping = fyne.TextWrapWord

	items := make([]*widget.FormItem, 0, len(detailFieldNames))
	for _, name := range detailFieldNames {
		value := widget.NewLabel(emptyDetailValue)
		value.Wrapping = fyne.TextWrapWord
		value.Selectable = true
		details.values[name] = value
		items = append(items, widget.NewFormItem(name, value))
	}

	details.scroll = container.NewVScroll(widget.NewForm(items...))
	details.content = container.NewStack(container.NewCenter(details.placeholder), details.scroll)
	details.scroll.Hide()
	return details
}

func (d *certificateDetails) clear(message string) {
	d.placeholder.SetText(message)
	d.scroll.Hide()
	d.placeholder.Show()
}

func (d *certificateDetails) setCertificate(cert *certificate.CertificateInfo) {
	for _, row := range certificateDetailRows(cert) {
		d.values[row.name].SetText(row.value)
		if row.name == "Status" {
			setStatusImportance(d.values[row.name], strings.ToLower(row.value))
		}
	}
	d.placeholder.Hide()
	d.scroll.Show()
	d.scroll.ScrollToTop()
}

func certificateDetailRows(cert *certificate.CertificateInfo) []detailRow {
	return []detailRow{
		{name: "File", value: detailValue(cert.Filename)},
		{name: "Encoding", value: detailValue(cert.Encoding)},
		{name: "Status", value: strings.ToUpper(cert.Status())},
		{name: "Common Name", value: detailValue(cert.CommonName)},
		{name: "Subject", value: detailValue(cert.Subject)},
		{name: "Issuer", value: detailValue(cert.Issuer)},
		{name: "Valid From", value: formatCertificateTime(cert.NotBefore)},
		{name: "Valid Until", value: formatCertificateTime(cert.NotAfter)},
		{name: "Signature Algorithm", value: detailValue(cert.Algorithm)},
		{name: "Public Key", value: formatPublicKey(cert)},
		{name: "Serial Number", value: detailValue(cert.SerialNumber)},
		{name: "Certificate Authority", value: formatYesNo(cert.IsCA)},
		{name: "Subject Alternative Names", value: detailList(cert.SANs)},
		{name: "Key Usage", value: detailList(cert.KeyUsageStrings)},
		{name: "Extended Key Usage", value: detailList(cert.ExtKeyUsageStrings)},
		{name: "Subject Key ID", value: detailValue(cert.SubjectKeyID)},
		{name: "Authority Key ID", value: detailValue(cert.AuthorityKeyID)},
		{name: "CRL Distribution Points", value: detailList(cert.CRLDistributionPoints)},
		{name: "OCSP Servers", value: detailList(cert.OCSPServers)},
		{name: "Certificate Policies", value: detailList(cert.CertificatePolicies)},
		{name: "Quantum Safe", value: formatYesNo(cert.IsQuantumSafe)},
		{name: "PQC Types", value: detailList(cert.PQCTypes)},
		{name: "Weak", value: formatYesNo(cert.IsWeak)},
		{name: "Weak Reasons", value: detailList(cert.WeakReasons)},
	}
}

func formatCertificateTime(value time.Time) string {
	if value.IsZero() {
		return emptyDetailValue
	}
	return value.Format("2006-01-02 15:04:05 MST")
}

func formatPublicKey(cert *certificate.CertificateInfo) string {
	keyType := detailValue(cert.KeyType)
	if cert.Bits > 0 {
		return fmt.Sprintf("%s (%d bits)", keyType, cert.Bits)
	}
	return keyType
}

func detailValue(value string) string {
	if strings.TrimSpace(value) == "" {
		return emptyDetailValue
	}
	return value
}

func detailList(values []string) string {
	if len(values) == 0 {
		return emptyDetailValue
	}
	return strings.Join(values, "\n")
}

func formatYesNo(value bool) string {
	if value {
		return "Yes"
	}
	return "No"
}

func setStatusImportance(label *widget.Label, status string) {
	switch status {
	case "valid":
		label.Importance = widget.SuccessImportance
	case "expiring soon":
		label.Importance = widget.WarningImportance
	case "expired":
		label.Importance = widget.DangerImportance
	default:
		label.Importance = widget.MediumImportance
	}
	label.Refresh()
}
