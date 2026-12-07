// Package pdf renders a recovery kit as an A4 PDF to print: a cover page with
// the key, the store and the restore procedure, the paper-key text, and the
// QR codes.
package pdf

import (
	"bytes"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"io"
	"strings"

	"codeberg.org/go-pdf/fpdf"
	"github.com/boombuler/barcode/qr"

	"github.com/elpasaporte/respaldo/internal/domain/kit"
	"github.com/elpasaporte/respaldo/internal/domain/qrchunk"
)

const (
	margin      = 15.0
	pageWidth   = 210.0
	textWidth   = pageWidth - 2*margin
	qrSize      = 80.0
	qrColumns   = 2
	qrRows      = 2
	qrPixels    = 900
	quietZone   = 4
	half        = 0x7FFF // the middle of a 16-bit colour channel
	lineHeight  = 5.0
	paperHeight = 3.6
)

// Render writes the kit as a PDF to w.
func Render(w io.Writer, k kit.Kit) error {
	doc := fpdf.New("P", "mm", "A4", "")
	tr := doc.UnicodeTranslatorFromDescriptor("")

	doc.SetMargins(margin, margin, margin)
	doc.SetAutoPageBreak(true, margin+5)
	doc.SetTitle("respaldo recovery kit "+k.Fingerprint, true)
	doc.SetCreator("respaldo", true)
	doc.SetCreationDate(k.Created)
	doc.SetModificationDate(k.Created)
	doc.AliasNbPages("")
	doc.SetFooterFunc(func() {
		doc.SetY(-margin)
		doc.SetFont("Helvetica", "I", 8)
		doc.SetTextColor(90, 90, 90)
		doc.CellFormat(0, 5, fmt.Sprintf("respaldo recovery kit - %s - keep offline - page %d of {nb}",
			k.Fingerprint, doc.PageNo()), "", 0, "C", false, 0, "")
	})

	cover(doc, tr, k)
	paperKey(doc, k)

	if err := codes(doc, "Secret key codes (S)",
		"These codes hold the same data as the paper-key pages.", k.SecretCodes); err != nil {
		return err
	}

	if err := codes(doc, "Public key codes (P)",
		"These codes hold the public key, so the kit restores with nothing else.", k.PublicCodes); err != nil {
		return err
	}

	if err := doc.Output(w); err != nil {
		return fmt.Errorf("writing the PDF: %w", err)
	}

	return nil
}

func heading(doc *fpdf.Fpdf, text string) {
	doc.Ln(3)
	doc.SetFont("Helvetica", "B", 13)
	doc.SetTextColor(0, 0, 0)
	doc.CellFormat(0, 8, text, "", 1, "L", false, 0, "")
	doc.SetFont("Helvetica", "", 10)
}

func field(doc *fpdf.Fpdf, tr func(string) string, label, value string) {
	doc.SetFont("Helvetica", "B", 10)
	doc.CellFormat(32, lineHeight, label, "", 0, "L", false, 0, "")
	doc.SetFont("Helvetica", "", 10)
	doc.MultiCell(textWidth-32, lineHeight, tr(value), "", "L", false)
}

func cover(doc *fpdf.Fpdf, tr func(string) string, k kit.Kit) {
	doc.AddPage()
	doc.SetFont("Helvetica", "B", 22)
	doc.CellFormat(0, 12, "Recovery kit", "", 1, "L", false, 0, "")
	doc.SetFont("Helvetica", "", 11)
	doc.CellFormat(0, 6, "The GPG key of a gopass password store, on paper.", "", 1, "L", false, 0, "")
	doc.Ln(4)

	doc.SetFillColor(253, 232, 232)
	doc.SetTextColor(150, 0, 0)
	doc.SetFont("Helvetica", "B", 10)
	doc.MultiCell(textWidth, lineHeight, "This paper is as sensitive as the key itself. Keep it offline, "+
		"somewhere safe, like a passport. Never store this PDF in a cloud drive, a mailbox or a chat: "+
		"print it, then delete the file.", "1", "L", true)
	doc.SetTextColor(0, 0, 0)

	heading(doc, "Key")
	field(doc, tr, "Fingerprint", k.Fingerprint)

	for _, uid := range k.UserIDs {
		field(doc, tr, "User ID", uid)
	}

	protection := "Yes: the paper still needs the passphrase."
	if !k.Protected {
		protection = "NO: the key had no passphrase, so this paper alone is the key."
	}

	field(doc, tr, "Passphrase", protection)
	field(doc, tr, "Made", k.Created.Format("2006-01-02 15:04 MST"))

	heading(doc, "Password store")
	field(doc, tr, "Folder", k.Store.Path)

	for _, remote := range k.Store.Remotes {
		field(doc, tr, "Remote "+remote.Name, remote.URL)
	}

	for _, r := range k.Store.Recipients {
		folder := r.Folder
		if folder == "" {
			folder = "(root)"
		}

		field(doc, tr, "Recipients", folder+": "+strings.Join(r.IDs, ", "))
	}

	heading(doc, "How to restore")

	for i, step := range k.Procedure() {
		doc.CellFormat(8, lineHeight, fmt.Sprintf("%d.", i+1), "", 0, "R", false, 0, "")
		doc.MultiCell(textWidth-8, lineHeight, tr(step), "", "L", false)
		doc.Ln(1)
	}
}

func paperKey(doc *fpdf.Fpdf, k kit.Kit) {
	doc.AddPage()
	heading(doc, "Paper key")
	doc.MultiCell(textWidth, lineHeight, "The secret parts of the key in paperkey's format. "+
		"Type the numbered lines back only when a QR code does not scan.", "", "L", false)
	doc.Ln(2)
	doc.SetFont("Courier", "", 8.5)

	for line := range strings.Lines(k.PaperText) {
		doc.CellFormat(0, paperHeight, strings.TrimRight(line, "\n"), "", 1, "L", false, 0, "")
	}
}

func codes(doc *fpdf.Fpdf, title, note string, payloads []string) error {
	perPage := qrColumns * qrRows
	top := 0.0

	for i, payload := range payloads {
		slot := i % perPage
		if slot == 0 {
			doc.AddPage()
			heading(doc, title)
			doc.MultiCell(textWidth, lineHeight, note+" Scan them in any order.", "", "L", false)
			top = doc.GetY() + 4
		}

		column := textWidth / qrColumns
		x := margin + float64(slot%qrColumns)*column + (column-qrSize)/2
		y := top + float64(slot/qrColumns)*(qrSize+12)
		name := fmt.Sprintf("%s-%d", title, i)

		if err := register(doc, name, payload); err != nil {
			return err
		}

		doc.ImageOptions(name, x, y, qrSize, qrSize, false, fpdf.ImageOptions{ImageType: "PNG"}, 0, "")
		doc.SetXY(x, y+qrSize+1)
		doc.SetFont("Helvetica", "B", 10)
		doc.CellFormat(qrSize, lineHeight, label(payload), "", 0, "C", false, 0, "")
	}

	return nil
}

// register draws payload as a QR code and adds it to the document as name.
func register(doc *fpdf.Fpdf, name, payload string) error {
	code, err := QRCode(payload)
	if err != nil {
		return err
	}

	var img bytes.Buffer
	if err := png.Encode(&img, code); err != nil {
		return fmt.Errorf("encoding the QR code %s: %w", label(payload), err)
	}

	doc.RegisterImageOptionsReader(name, fpdf.ImageOptions{ImageType: "PNG"}, &img)

	if doc.Err() {
		return fmt.Errorf("adding the QR code %s: %w", label(payload), doc.Error())
	}

	return nil
}

// QRCode draws payload as a QR code image, in alphanumeric mode with error
// correction level M, inside the four-module white border scanners need.
func QRCode(payload string) (image.Image, error) {
	code, err := qr.Encode(payload, qr.M, qr.AlphaNumeric)
	if err != nil {
		return nil, fmt.Errorf("making the QR code %s: %w", label(payload), err)
	}

	modules := code.Bounds().Dx()
	scale := max(1, qrPixels/(modules+2*quietZone))
	side := (modules + 2*quietZone) * scale

	img := image.NewGray(image.Rect(0, 0, side, side))
	draw.Draw(img, img.Bounds(), image.White, image.Point{X: 0, Y: 0}, draw.Src)

	for y := range modules {
		for x := range modules {
			if luminance, _, _, _ := code.At(x, y).RGBA(); luminance > half {
				continue
			}

			cell := image.Rect(x+quietZone, y+quietZone, x+quietZone+1, y+quietZone+1)
			dark := image.Rectangle{Min: cell.Min.Mul(scale), Max: cell.Max.Mul(scale)}
			draw.Draw(img, dark, image.Black, image.Point{X: 0, Y: 0}, draw.Src)
		}
	}

	return img, nil
}

// label names a payload by its kind and place, as "S 2/5".
func label(payload string) string {
	fields := strings.Split(strings.TrimPrefix(payload, qrchunk.Prefix), ":")
	if len(fields) < 2 {
		return ""
	}

	return fields[0] + " " + fields[1]
}
