// Package paperkey implements the format of David Shaw's paperkey: the secret
// parts of an OpenPGP secret key, without the public parts that anyone can
// get again, so that the rest fits on paper.
//
// The binary layout is paperkey's version 0:
//
//	1 octet   format version (0)
//	repeated for the primary key and every subkey:
//	1 octet   key version (4, 5 or 6)
//	n octets  fingerprint (20 for v4, 32 for v5 and v6)
//	2 octets  big-endian length of the secret data
//	n octets  secret data: the secret key packet after its public part,
//	          from the string-to-key usage octet to the end of the packet
package paperkey

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// FormatVersion is the paperkey format version this package reads and writes.
const FormatVersion = 0

// Fingerprint sizes by key version.
const (
	v4FingerprintSize = 20
	v6FingerprintSize = 32
	lengthSize        = 2
)

var (
	// ErrNoSecretKey reports input with no secret key or subkey packet.
	ErrNoSecretKey = errors.New("no secret key packet found")
	// ErrMalformed reports paper data that does not follow the format.
	ErrMalformed = errors.New("malformed paperkey data")
	// ErrMissingSecret reports a public key or subkey with no matching secret.
	ErrMissingSecret = errors.New("no secret data for key")
)

// Secret is the secret part of one key or subkey.
type Secret struct {
	Version     byte
	Fingerprint []byte
	Data        []byte
}

// Protected reports whether the secret data is encrypted with a passphrase.
// A string-to-key usage octet of 0 means the key material is in the clear.
func (s Secret) Protected() bool {
	return len(s.Data) > 0 && s.Data[0] != 0
}

// Extract takes a binary secret key export (as `gpg --export-secret-keys`
// writes it) and returns the secret part of the primary key and of every
// subkey, in the order of the export.
func Extract(secretKey []byte) ([]Secret, error) {
	packets, err := ReadPackets(secretKey)
	if err != nil {
		return nil, err
	}

	var secrets []Secret

	for _, pkt := range packets {
		if pkt.Tag != TagSecretKey && pkt.Tag != TagSecretSubkey {
			continue
		}

		secret, err := extractOne(pkt)
		if err != nil {
			return nil, err
		}

		secrets = append(secrets, secret)
	}

	if len(secrets) == 0 {
		return nil, ErrNoSecretKey
	}

	return secrets, nil
}

func extractOne(pkt Packet) (Secret, error) {
	parsed, err := packet.Read(bytes.NewReader(pkt.Bytes()))
	if err != nil {
		return Secret{}, fmt.Errorf("parsing secret key packet: %w", err)
	}

	priv, ok := parsed.(*packet.PrivateKey)
	if !ok {
		return Secret{}, fmt.Errorf("%w: tag %d is not a secret key", ErrMalformed, pkt.Tag)
	}

	var public bytes.Buffer
	if err := priv.PublicKey.Serialize(&public); err != nil {
		return Secret{}, fmt.Errorf("serialising the public part: %w", err)
	}

	publicPackets, err := ReadPackets(public.Bytes())
	if err != nil || len(publicPackets) != 1 {
		return Secret{}, fmt.Errorf("%w: public part of %X", ErrMalformed, priv.Fingerprint)
	}

	prefix := publicPackets[0].Body
	if !bytes.HasPrefix(pkt.Body, prefix) {
		return Secret{}, fmt.Errorf("%w: public part of %X does not match its packet", ErrMalformed, priv.Fingerprint)
	}

	data := bytes.Clone(pkt.Body[len(prefix):])
	if len(data) > math.MaxUint16 {
		return Secret{}, fmt.Errorf("%w: secret data of %X is too long", ErrMalformed, priv.Fingerprint)
	}

	return Secret{Version: pkt.Body[0], Fingerprint: bytes.Clone(priv.Fingerprint), Data: data}, nil
}

// Encode writes secrets in paperkey's binary format.
func Encode(secrets []Secret) []byte {
	out := []byte{FormatVersion}

	for _, s := range secrets {
		out = append(out, s.Version)
		out = append(out, s.Fingerprint...)
		// Extract refuses data longer than 65535 octets.
		out = binary.BigEndian.AppendUint16(out, uint16(len(s.Data))) //nolint:gosec // checked in Extract
		out = append(out, s.Data...)
	}

	return out
}

// Decode reads paperkey's binary format.
func Decode(data []byte) ([]Secret, error) {
	if len(data) == 0 || data[0] != FormatVersion {
		return nil, fmt.Errorf("%w: unknown format version", ErrMalformed)
	}

	data = data[1:]

	var secrets []Secret

	for len(data) > 0 {
		version := data[0]

		size, err := fingerprintSize(version)
		if err != nil {
			return nil, err
		}

		if len(data) < 1+size+lengthSize {
			return nil, fmt.Errorf("%w: truncated key header", ErrMalformed)
		}

		fingerprint := data[1 : 1+size]
		length := int(binary.BigEndian.Uint16(data[1+size:]))
		data = data[1+size+lengthSize:]

		if len(data) < length {
			return nil, fmt.Errorf("%w: truncated secret data", ErrMalformed)
		}

		secrets = append(secrets, Secret{
			Version:     version,
			Fingerprint: bytes.Clone(fingerprint),
			Data:        bytes.Clone(data[:length]),
		})
		data = data[length:]
	}

	if len(secrets) == 0 {
		return nil, ErrNoSecretKey
	}

	return secrets, nil
}

func fingerprintSize(version byte) (int, error) {
	switch version {
	case 4: //nolint:mnd // key version 4
		return v4FingerprintSize, nil
	case 5, 6: //nolint:mnd // key versions 5 and 6
		return v6FingerprintSize, nil
	default:
		return 0, fmt.Errorf("%w: key version %d", ErrMalformed, version)
	}
}

// Restore rebuilds a binary secret key from the public key and the secrets:
// each public key or subkey packet gets its secret data appended and its tag
// switched to the secret one; user IDs and signatures are copied as they are.
// The result is checked to parse as an OpenPGP key.
func Restore(publicKey []byte, secrets []Secret) ([]byte, error) {
	packets, err := ReadPackets(publicKey)
	if err != nil {
		return nil, err
	}

	byFingerprint := make(map[string]Secret, len(secrets))
	for _, s := range secrets {
		byFingerprint[hex.EncodeToString(s.Fingerprint)] = s
	}

	var out []byte

	for _, pkt := range packets {
		if pkt.Tag == TagPublicKey || pkt.Tag == TagPublicSubkey {
			pkt, err = attachSecret(pkt, byFingerprint)
			if err != nil {
				return nil, err
			}
		}

		out = append(out, pkt.Bytes()...)
	}

	if _, err := openpgp.ReadKeyRing(bytes.NewReader(out)); err != nil {
		return nil, fmt.Errorf("the rebuilt key does not parse: %w", err)
	}

	return out, nil
}

func attachSecret(pkt Packet, secrets map[string]Secret) (Packet, error) {
	parsed, err := packet.Read(bytes.NewReader(pkt.Bytes()))
	if err != nil {
		return Packet{}, fmt.Errorf("parsing public key packet: %w", err)
	}

	pub, ok := parsed.(*packet.PublicKey)
	if !ok {
		return Packet{}, fmt.Errorf("%w: tag %d is not a public key", ErrMalformed, pkt.Tag)
	}

	secret, ok := secrets[hex.EncodeToString(pub.Fingerprint)]
	if !ok {
		return Packet{}, fmt.Errorf("%w %X", ErrMissingSecret, pub.Fingerprint)
	}

	tag := TagSecretKey
	if pkt.Tag == TagPublicSubkey {
		tag = TagSecretSubkey
	}

	body := make([]byte, 0, len(pkt.Body)+len(secret.Data))
	body = append(body, pkt.Body...)
	body = append(body, secret.Data...)

	return Packet{Tag: tag, Body: body}, nil
}
