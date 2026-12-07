package cmd_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/elpasaporte/respaldo/internal/cmd"
	"github.com/elpasaporte/respaldo/internal/domain/kit"
	"github.com/elpasaporte/respaldo/internal/infra/gpg"
	"github.com/elpasaporte/respaldo/internal/infra/store"
)

const (
	passphrase = "correct horse battery staple"
	message    = "a secret for the round trip"
)

// TestKitAndRestoreWithGPG makes a throwaway key in a temporary GNUPGHOME,
// makes a kit for a throwaway store, restores the key from the kit's codes
// into a second empty GNUPGHOME, and checks that gpg there decrypts a message
// encrypted to the original key. It cannot run in parallel: it sets
// GNUPGHOME for the whole process.
func TestKitAndRestoreWithGPG(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg is not installed")
	}

	// gpg-agent's socket lives in GNUPGHOME, and a socket path is limited to
	// about 100 octets, so the homes go in a short folder, not t.TempDir().
	work, err := os.MkdirTemp("", "rsp") //nolint:usetesting // t.TempDir() paths are too long for a socket
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(work) })

	source := gnupgHome(t, work, "a")
	target := gnupgHome(t, work, "b")

	gpgRun(t, source, nil, "--quick-generate-key", "respaldo test", "ed25519", "sign", "never")
	fingerprint := strings.TrimSpace(string(gpgRun(t, source, nil, "--with-colons", "--list-secret-keys")))
	fingerprint = fingerprintOf(t, fingerprint)
	gpgRun(t, source, nil, "--quick-add-key", fingerprint, "cv25519", "encr", "never")

	storeDir := filepath.Join(work, "store")
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(storeDir, ".gpg-id"), []byte(fingerprint+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GNUPGHOME", source)

	pdfPath := filepath.Join(work, "kit.pdf")
	run(t, "kit", "--store", storeDir, "--out", pdfPath)

	data, err := os.ReadFile(pdfPath) //nolint:gosec // the test made this path
	if err != nil || !bytes.HasPrefix(data, []byte("%PDF-")) {
		t.Fatalf("the kit is not a PDF: %v", err)
	}

	// The PDF carries the same codes as a kit built from the same exports;
	// write them as a QR reader would, one per line.
	scanned := filepath.Join(work, "scanned.txt")
	k := buildKit(t, storeDir, fingerprint)

	codes := strings.Join(append(k.PublicCodes, k.SecretCodes...), "\n")
	if err := os.WriteFile(scanned, []byte(codes), 0o600); err != nil {
		t.Fatal(err)
	}

	restored := filepath.Join(work, "secret.asc")
	run(t, "restore", "--in", scanned, "--out", restored)

	ciphertext := gpgRun(t, source, strings.NewReader(message),
		"--encrypt", "--trust-model", "always", "--recipient", fingerprint)

	gpgRun(t, target, nil, "--import", restored)

	if got := string(gpgRun(t, target, bytes.NewReader(ciphertext), "--decrypt")); got != message {
		t.Fatalf("decrypted %q, want %q", got, message)
	}
}

func run(t *testing.T, args ...string) {
	t.Helper()

	root := cmd.Command()
	root.ErrWriter = &bytes.Buffer{}

	if err := root.Run(t.Context(), append([]string{"respaldo"}, args...)); err != nil {
		t.Fatalf("respaldo %v: %v", args, err)
	}
}

func buildKit(t *testing.T, storeDir, fingerprint string) kit.Kit {
	t.Helper()

	ctx := t.Context()
	g := gpg.New("")

	st, err := store.Read(ctx, storeDir)
	if err != nil {
		t.Fatalf("store.Read: %v", err)
	}

	public, err := g.ExportPublic(ctx, fingerprint)
	if err != nil {
		t.Fatalf("ExportPublic: %v", err)
	}

	secret, err := g.ExportSecret(ctx, fingerprint)
	if err != nil {
		t.Fatalf("ExportSecret: %v", err)
	}

	k, err := kit.Build(st, secret, public, time.Now())
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	return k
}

// gnupgHome makes an empty GNUPGHOME whose gpg takes the test passphrase from
// a file instead of a pinentry, and stops its agent when the test ends.
func gnupgHome(t *testing.T, work, name string) string {
	t.Helper()

	home := filepath.Join(work, name)
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	passFile := filepath.Join(home, "passphrase")
	files := map[string]string{
		passFile:                              passphrase,
		filepath.Join(home, "gpg.conf"):       "batch\npinentry-mode loopback\npassphrase-file " + passFile + "\n",
		filepath.Join(home, "gpg-agent.conf"): "allow-loopback-pinentry\n",
	}

	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Cleanup(func() {
		kill := exec.CommandContext(context.Background(), "gpgconf", "--kill", "gpg-agent")
		kill.Env = append(os.Environ(), "GNUPGHOME="+home)
		_ = kill.Run()
	})

	return home
}

func gpgRun(t *testing.T, home string, stdin io.Reader, args ...string) []byte {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "gpg", args...) //nolint:gosec // the test's own fixed arguments
	cmd.Env = append(os.Environ(), "GNUPGHOME="+home)

	var stdout, stderr bytes.Buffer

	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if stdin != nil {
		cmd.Stdin = stdin
	}

	if err := cmd.Run(); err != nil {
		t.Fatalf("gpg %v: %v: %s", args, err, stderr.String())
	}

	return stdout.Bytes()
}

func fingerprintOf(t *testing.T, listing string) string {
	t.Helper()

	for line := range strings.Lines(listing) {
		if fields := strings.Split(line, ":"); fields[0] == "fpr" {
			return fields[9]
		}
	}

	t.Fatalf("no fingerprint in %q", listing)

	return ""
}
