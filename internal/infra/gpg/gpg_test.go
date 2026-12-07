package gpg_test

import (
	"testing"

	"github.com/elpasaporte/respaldo/internal/infra/gpg"
)

func TestPrimaryFingerprint(t *testing.T) {
	t.Parallel()

	listing := "sec:u:255:22:AAAA:1:::u:::scESC:::+:::ed25519:::0:\n" +
		"fpr:::::::::1111111111111111111111111111111111111111:\n" +
		"grp:::::::::2222:\n" +
		"uid:u::::1::3333::respaldo test::::::::::0:\n" +
		"ssb:u:255:18:BBBB:1::::::e:::+:::cv25519::\n" +
		"fpr:::::::::4444444444444444444444444444444444444444:\n"

	if got := gpg.PrimaryFingerprint([]byte(listing)); got != "1111111111111111111111111111111111111111" {
		t.Fatalf("primaryFingerprint = %q", got)
	}

	if got := gpg.PrimaryFingerprint([]byte("ssb:u:255:18:BBBB\nfpr:::::::::4444:\n")); got != "" {
		t.Fatalf("primaryFingerprint of a subkey-only listing = %q, want none", got)
	}
}
