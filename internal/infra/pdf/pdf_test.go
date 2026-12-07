package pdf_test

import (
	"bytes"
	"fmt"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/elpasaporte/respaldo/internal/domain/kit"
	"github.com/elpasaporte/respaldo/internal/infra/pdf"
)

func TestRender(t *testing.T) {
	t.Parallel()

	k := newKit(t)

	var out bytes.Buffer
	if err := pdf.Render(&out, k); err != nil {
		t.Fatalf("Render: %v", err)
	}

	if !bytes.HasPrefix(out.Bytes(), []byte("%PDF-")) {
		t.Fatal("Render did not write a PDF")
	}
}

// TestQRCodesDecode checks that every code holds its payload. gozxing's
// finder misses some valid codes, so it reads them as pure barcodes;
// TestQRCodesScanWithZbar checks the finding with a real scanner.
func TestQRCodesDecode(t *testing.T) {
	t.Parallel()

	k := newKit(t)
	hints := map[gozxing.DecodeHintType]any{gozxing.DecodeHintType_PURE_BARCODE: true}

	for _, payload := range append(k.SecretCodes, k.PublicCodes...) {
		img, err := pdf.QRCode(payload)
		if err != nil {
			t.Fatalf("QRCode: %v", err)
		}

		bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
		if err != nil {
			t.Fatalf("reading the image: %v", err)
		}

		result, err := qrcode.NewQRCodeReader().Decode(bitmap, hints)
		if err != nil {
			t.Fatalf("scanning the code: %v", err)
		}

		if result.GetText() != payload {
			t.Fatalf("scanned %q, want %q", result.GetText(), payload)
		}
	}
}

// TestQRCodesScanWithZbar scans every code with zbarimg, when it is installed,
// the way a phone finds a code on paper.
func TestQRCodesScanWithZbar(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("zbarimg"); err != nil {
		t.Skip("zbarimg is not installed")
	}

	k := newKit(t)
	dir := t.TempDir()

	for i, payload := range append(k.SecretCodes, k.PublicCodes...) {
		img, err := pdf.QRCode(payload)
		if err != nil {
			t.Fatalf("QRCode: %v", err)
		}

		path := filepath.Join(dir, fmt.Sprintf("%d.png", i))

		var encoded bytes.Buffer
		if err := png.Encode(&encoded, img); err != nil {
			t.Fatalf("encoding the image: %v", err)
		}

		if err := os.WriteFile(path, encoded.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}

		//nolint:gosec // the test's own image in its temporary folder
		out, err := exec.CommandContext(t.Context(), "zbarimg", "--quiet", "--raw", path).Output()
		if err != nil {
			t.Fatalf("zbarimg: %v", err)
		}

		if got := strings.TrimSpace(string(out)); got != payload {
			t.Fatalf("zbarimg read %q, want %q", got, payload)
		}
	}
}

func newKit(t *testing.T) kit.Kit {
	t.Helper()

	config := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 3072}

	entity, err := openpgp.NewEntity("respaldo test", "", "", config)
	if err != nil {
		t.Fatalf("NewEntity: %v", err)
	}

	var secret, public bytes.Buffer

	if err := entity.SerializePrivateWithoutSigning(&secret, config); err != nil {
		t.Fatalf("SerializePrivate: %v", err)
	}

	if err := entity.Serialize(&public); err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	store := kit.Store{
		Path:    "/stores/root",
		Remotes: []kit.Remote{{Name: "origin", URL: "https://example.invalid/store.git"}},
		Recipients: []kit.Recipients{
			{Folder: "", IDs: []string{"0xDEADBEEF"}},
			{Folder: "team", IDs: []string{"0x1", "0x2"}},
		},
	}

	k, err := kit.Build(store, secret.Bytes(), public.Bytes(), time.Now())
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	return k
}
