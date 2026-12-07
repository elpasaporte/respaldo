package paperkey_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/elpasaporte/respaldo/internal/domain/paperkey"
)

const message = "a secret for the round trip"

func TestCRC24(t *testing.T) {
	t.Parallel()

	if got := paperkey.CRC24([]byte("123456789")); got != 0x21CF02 {
		t.Fatalf("CRC24 check value = %06X, want 21CF02", got)
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	cases := map[string]*packet.Config{
		"v4 ed25519": {Algorithm: packet.PubKeyAlgoEdDSA},
		"v4 rsa":     {Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048},
		"v6 ed25519": {Algorithm: packet.PubKeyAlgoEd25519, V6Keys: true},
	}

	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			roundTrip(t, config)
		})
	}
}

// roundTrip extracts the secret parts of a fresh key, prints and parses them
// as paper text, rebuilds the key from its public half, and checks that the
// result is the original key and decrypts a message.
func roundTrip(t *testing.T, config *packet.Config) {
	t.Helper()

	passphrase := []byte("correct horse battery staple")
	secretKey, publicKey := newKey(t, config, passphrase)

	secrets, err := paperkey.Extract(secretKey)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}

	if len(secrets) != 2 {
		t.Fatalf("Extract returned %d keys, want the primary and one subkey", len(secrets))
	}

	for _, s := range secrets {
		if !s.Protected() {
			t.Fatalf("secret of %X is not protected", s.Fingerprint)
		}
	}

	data, err := paperkey.ParseText(paperkey.FormatText("TEST", paperkey.Encode(secrets)))
	if err != nil {
		t.Fatalf("ParseText: %v", err)
	}

	decoded, err := paperkey.Decode(data)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	restored, err := paperkey.Restore(publicKey, decoded)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}

	if !bytes.Equal(restored, secretKey) {
		t.Fatal("the restored key differs from the original")
	}

	if got := decrypt(t, restored, encrypt(t, publicKey), passphrase); got != message {
		t.Fatalf("decrypted %q, want %q", got, message)
	}
}

func TestUnprotectedKey(t *testing.T) {
	t.Parallel()

	secretKey, _ := newKey(t, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA}, nil)

	secrets, err := paperkey.Extract(secretKey)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}

	if secrets[0].Protected() {
		t.Fatal("a key without a passphrase reads as protected")
	}
}

func TestParseTextFindsTypo(t *testing.T) {
	t.Parallel()

	secretKey, _ := newKey(t, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA}, nil)

	secrets, err := paperkey.Extract(secretKey)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}

	text := paperkey.FormatText("TEST", paperkey.Encode(secrets))
	lines := strings.Split(text, "\n")

	for i, line := range lines {
		if strings.HasPrefix(line, "  2: ") {
			// Swap the first octet of line 2 for one that differs from it.
			octet := line[5:7]
			replacement := "00"

			if octet == replacement {
				replacement = "FF"
			}

			lines[i] = line[:5] + replacement + line[7:]
		}
	}

	_, err = paperkey.ParseText(strings.Join(lines, "\n"))
	if !errors.Is(err, paperkey.ErrMalformed) || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("ParseText error = %v, want a CRC error on line 2", err)
	}
}

func TestRestoreNeedsEverySecret(t *testing.T) {
	t.Parallel()

	secretKey, publicKey := newKey(t, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA}, nil)

	secrets, err := paperkey.Extract(secretKey)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}

	_, err = paperkey.Restore(publicKey, secrets[:1])
	if !errors.Is(err, paperkey.ErrMissingSecret) {
		t.Fatalf("Restore error = %v, want ErrMissingSecret", err)
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	t.Parallel()

	for _, data := range [][]byte{nil, {1}, {0, 4, 1, 2}, {0, 9}} {
		_, err := paperkey.Decode(data)
		if !errors.Is(err, paperkey.ErrMalformed) && !errors.Is(err, paperkey.ErrNoSecretKey) {
			t.Fatalf("Decode(%x) error = %v", data, err)
		}
	}
}

// newKey makes a throwaway key with a signing primary and an encryption
// subkey, protected by passphrase unless it is nil, and returns its binary
// secret and public exports.
func newKey(t *testing.T, config *packet.Config, passphrase []byte) ([]byte, []byte) {
	t.Helper()

	entity, err := openpgp.NewEntity("respaldo test", "", "", config)
	if err != nil {
		t.Fatalf("NewEntity: %v", err)
	}

	if passphrase != nil {
		if err := entity.EncryptPrivateKeys(passphrase, config); err != nil {
			t.Fatalf("EncryptPrivateKeys: %v", err)
		}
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

func encrypt(t *testing.T, publicKey []byte) []byte {
	t.Helper()

	keyring, err := openpgp.ReadKeyRing(bytes.NewReader(publicKey))
	if err != nil {
		t.Fatalf("ReadKeyRing: %v", err)
	}

	var out bytes.Buffer

	w, err := openpgp.Encrypt(&out, keyring, nil, nil, nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if _, err := io.WriteString(w, message); err != nil {
		t.Fatalf("writing the message: %v", err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("closing the message: %v", err)
	}

	return out.Bytes()
}

func decrypt(t *testing.T, secretKey, ciphertext, passphrase []byte) string {
	t.Helper()

	keyring, err := openpgp.ReadKeyRing(bytes.NewReader(secretKey))
	if err != nil {
		t.Fatalf("ReadKeyRing: %v", err)
	}

	if err := keyring[0].DecryptPrivateKeys(passphrase); err != nil {
		t.Fatalf("DecryptPrivateKeys: %v", err)
	}

	details, err := openpgp.ReadMessage(bytes.NewReader(ciphertext), keyring, nil, nil)
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}

	plain, err := io.ReadAll(details.UnverifiedBody)
	if err != nil {
		t.Fatalf("reading the plaintext: %v", err)
	}

	return string(plain)
}
