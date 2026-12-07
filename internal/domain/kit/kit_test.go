package kit_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/elpasaporte/respaldo/internal/domain/kit"
)

func TestBuildAndRestore(t *testing.T) {
	t.Parallel()

	secretKey, publicKey := newKey(t)
	store := kit.Store{
		Path:       "/stores/root",
		Remotes:    []kit.Remote{{Name: "origin", URL: "git@example.invalid:me/store.git"}},
		Recipients: []kit.Recipients{{Folder: "", IDs: []string{"0xDEADBEEF"}}},
	}

	k, err := kit.Build(store, secretKey, publicKey, time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if !k.Protected || len(k.UserIDs) != 1 || len(k.SecretCodes) == 0 || len(k.PublicCodes) == 0 {
		t.Fatalf("Build made an unexpected kit: %+v", k)
	}

	procedure := strings.Join(k.Procedure(), "\n")
	if !strings.Contains(procedure, "gopass clone git@example.invalid:me/store.git") {
		t.Fatalf("the procedure does not clone the remote:\n%s", procedure)
	}

	cases := map[string]struct {
		scanned string
		public  []byte
	}{
		"QR codes":             {scanned: strings.Join(append(k.SecretCodes, k.PublicCodes...), "\n"), public: nil},
		"paper text":           {scanned: k.PaperText, public: publicKey},
		"paper text and P QRs": {scanned: k.PaperText + strings.Join(k.PublicCodes, "\n"), public: nil},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			restored, err := kit.Restore(c.scanned, c.public)
			if err != nil {
				t.Fatalf("Restore: %v", err)
			}

			if !bytes.Equal(restored, secretKey) {
				t.Fatal("the restored key differs from the original")
			}
		})
	}
}

func TestRestoreWithoutPublicKey(t *testing.T) {
	t.Parallel()

	secretKey, publicKey := newKey(t)

	k, err := kit.Build(kit.Store{Path: "", Remotes: nil, Recipients: nil}, secretKey, publicKey, time.Now())
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if procedure := strings.Join(k.Procedure(), "\n"); !strings.Contains(procedure, "no git remote") {
		t.Fatalf("the procedure does not say the store has no remote:\n%s", procedure)
	}

	if _, err := kit.Restore(k.PaperText, nil); !errors.Is(err, kit.ErrNoPublicKey) {
		t.Fatalf("Restore error = %v, want ErrNoPublicKey", err)
	}
}

func TestFormatFingerprint(t *testing.T) {
	t.Parallel()

	if got := kit.FormatFingerprint([]byte{0xAB, 0xCD, 0x01, 0x23, 0x45}); got != "ABCD 0123 45" {
		t.Fatalf("FormatFingerprint = %q", got)
	}
}

func newKey(t *testing.T) ([]byte, []byte) {
	t.Helper()

	config := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA}

	entity, err := openpgp.NewEntity("respaldo test", "", "", config)
	if err != nil {
		t.Fatalf("NewEntity: %v", err)
	}

	if err := entity.EncryptPrivateKeys([]byte("passphrase"), config); err != nil {
		t.Fatalf("EncryptPrivateKeys: %v", err)
	}

	var secret, public bytes.Buffer

	if err := entity.SerializePrivateWithoutSigning(&secret, config); err != nil {
		t.Fatalf("SerializePrivate: %v", err)
	}

	if err := entity.Serialize(&public); err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	return secret.Bytes(), public.Bytes()
}
