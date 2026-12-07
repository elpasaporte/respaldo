package qrchunk_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"slices"
	"testing"

	"github.com/elpasaporte/respaldo/internal/domain/qrchunk"
)

func TestSplitJoin(t *testing.T) {
	t.Parallel()

	secret := make([]byte, 1000)
	public := make([]byte, 90)
	_, _ = rand.Read(secret)
	_, _ = rand.Read(public)

	payloads := append(qrchunk.Split(qrchunk.Secret, secret, 256), qrchunk.Split(qrchunk.Public, public, 256)...)
	if len(payloads) != 5 {
		t.Fatalf("Split made %d payloads, want 4 secret and 1 public", len(payloads))
	}

	// Scanned in any order, one twice, and in lower case.
	slices.Reverse(payloads)
	payloads = append(payloads, payloads[2])
	payloads[0] = string(bytes.ToLower([]byte(payloads[0])))

	for _, p := range payloads {
		if !qrchunk.IsPayload(p) {
			t.Fatalf("IsPayload(%q) = false", p)
		}
	}

	got, err := qrchunk.Join(payloads)
	if err != nil {
		t.Fatalf("Join: %v", err)
	}

	if !bytes.Equal(got[qrchunk.Secret], secret) || !bytes.Equal(got[qrchunk.Public], public) {
		t.Fatal("Join returned other data than was split")
	}
}

func TestJoinMissing(t *testing.T) {
	t.Parallel()

	payloads := qrchunk.Split(qrchunk.Secret, make([]byte, 600), 256)

	_, err := qrchunk.Join(payloads[1:])
	if !errors.Is(err, qrchunk.ErrIncomplete) {
		t.Fatalf("Join error = %v, want ErrIncomplete", err)
	}
}

func TestJoinOtherKit(t *testing.T) {
	t.Parallel()

	one := qrchunk.Split(qrchunk.Secret, bytes.Repeat([]byte{1}, 600), 256)
	other := qrchunk.Split(qrchunk.Secret, bytes.Repeat([]byte{2}, 600), 256)

	_, err := qrchunk.Join([]string{one[0], other[1], one[2]})
	if !errors.Is(err, qrchunk.ErrIncomplete) {
		t.Fatalf("Join error = %v, want ErrIncomplete", err)
	}
}

func TestJoinMalformed(t *testing.T) {
	t.Parallel()

	for _, p := range []string{
		"hello",
		"RESPALDO:1:X:1/1:000000:00",
		"RESPALDO:1:S:2/1:000000:00",
		"RESPALDO:1:S:1/1:00:00",
		"RESPALDO:1:S:1/1:000000:ZZ",
	} {
		if _, err := qrchunk.Join([]string{p}); !errors.Is(err, qrchunk.ErrMalformed) {
			t.Fatalf("Join(%q) error = %v, want ErrMalformed", p, err)
		}
	}
}
