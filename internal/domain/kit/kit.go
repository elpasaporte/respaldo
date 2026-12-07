// Package kit holds what goes on a recovery kit and how to get a key back
// from it, with no I/O: the caller brings the key exports and the store's
// details, and renders the kit.
package kit

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/elpasaporte/respaldo/internal/domain/paperkey"
	"github.com/elpasaporte/respaldo/internal/domain/qrchunk"
)

// ChunkSize is how many octets of data each QR code carries. With error
// correction level M this keeps a code small enough to scan from paper.
const ChunkSize = 256

// groupSize is how many hex digits FormatFingerprint puts in a group.
const groupSize = 4

// ErrNoPublicKey reports a restore with no public key to add the secrets to.
var ErrNoPublicKey = errors.New("no public key: scan the P codes of the kit or pass the public key")

// ErrNoKey reports a key export that holds no key.
var ErrNoKey = errors.New("the export holds no key")

// Remote is one git remote of the store.
type Remote struct {
	Name string
	URL  string
}

// Recipients are the key ids in one .gpg-id file; Folder is "" for the root.
type Recipients struct {
	Folder string
	IDs    []string
}

// Store is what the kit records about the password store.
type Store struct {
	Path       string
	Remotes    []Remote
	Recipients []Recipients
}

// Kit is everything printed on a recovery kit.
type Kit struct {
	Fingerprint string
	UserIDs     []string
	Protected   bool
	Created     time.Time
	Store       Store
	PaperText   string
	SecretCodes []string
	PublicCodes []string
}

// Build makes a kit from a binary secret key export, the binary public key of
// the same key and the store's details.
func Build(store Store, secretKey, publicKey []byte, now time.Time) (Kit, error) {
	keyring, err := openpgp.ReadKeyRing(bytes.NewReader(publicKey))
	if err != nil {
		return Kit{}, fmt.Errorf("reading the public key: %w", err)
	}

	if len(keyring) != 1 {
		return Kit{}, fmt.Errorf("%w: want exactly one key, got %d", ErrNoKey, len(keyring))
	}

	entity := keyring[0]

	secrets, err := paperkey.Extract(secretKey)
	if err != nil {
		return Kit{}, fmt.Errorf("extracting the secret parts: %w", err)
	}

	// The paper only helps if it rebuilds the key, so prove it now.
	data := paperkey.Encode(secrets)
	if _, err := paperkey.Restore(publicKey, secrets); err != nil {
		return Kit{}, fmt.Errorf("checking the kit restores: %w", err)
	}

	fingerprint := FormatFingerprint(entity.PrimaryKey.Fingerprint)

	protected := true
	for _, s := range secrets {
		protected = protected && s.Protected()
	}

	return Kit{
		Fingerprint: fingerprint,
		UserIDs:     slices.Sorted(maps.Keys(entity.Identities)),
		Protected:   protected,
		Created:     now,
		Store:       store,
		PaperText:   paperkey.FormatText(fingerprint, data),
		SecretCodes: qrchunk.Split(qrchunk.Secret, data, ChunkSize),
		PublicCodes: qrchunk.Split(qrchunk.Public, publicKey, ChunkSize),
	}, nil
}

// FormatFingerprint prints a fingerprint in upper-case groups of four.
func FormatFingerprint(fingerprint []byte) string {
	hexText := fmt.Sprintf("%X", fingerprint)
	groups := make([]string, 0, len(hexText)/groupSize)

	for chunk := range slices.Chunk([]byte(hexText), groupSize) {
		groups = append(groups, string(chunk))
	}

	return strings.Join(groups, " ")
}

// Restore rebuilds a binary secret key from scanned text: QR payloads one per
// line, or the numbered paper-key lines typed back. publicKey is used when it
// is not nil; otherwise the public key comes from the scanned P codes.
func Restore(scanned string, publicKey []byte) ([]byte, error) {
	var payloads []string

	for line := range strings.Lines(scanned) {
		if qrchunk.IsPayload(line) {
			payloads = append(payloads, line)
		}
	}

	joined, err := qrchunk.Join(payloads)
	if err != nil {
		return nil, fmt.Errorf("joining the QR codes: %w", err)
	}

	data, ok := joined[qrchunk.Secret]
	if !ok {
		data, err = paperkey.ParseText(scanned)
		if err != nil {
			return nil, fmt.Errorf("reading the paper-key lines: %w", err)
		}
	}

	if publicKey == nil {
		publicKey, ok = joined[qrchunk.Public]
		if !ok {
			return nil, ErrNoPublicKey
		}
	}

	secrets, err := paperkey.Decode(data)
	if err != nil {
		return nil, fmt.Errorf("decoding the secret parts: %w", err)
	}

	key, err := paperkey.Restore(publicKey, secrets)
	if err != nil {
		return nil, fmt.Errorf("rebuilding the key: %w", err)
	}

	return key, nil
}
