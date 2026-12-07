// Package gpg runs the gpg binary to read keys. respaldo never sees a
// passphrase: when an export needs one, gpg-agent asks through its pinentry.
package gpg

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

var (
	// ErrNoSecretKey reports that none of the asked ids has a secret key here.
	ErrNoSecretKey = errors.New("no secret key in the keyring for")
	// ErrEmpty reports a gpg run that printed nothing, which is how gpg
	// answers an export of a key it does not have.
	ErrEmpty = errors.New("gpg printed nothing")
)

// GPG runs one gpg binary; GNUPGHOME and the agent come from the environment.
type GPG struct {
	Binary string
}

// New returns a GPG that runs binary ("gpg" when empty).
func New(binary string) GPG {
	if binary == "" {
		binary = "gpg"
	}

	return GPG{Binary: binary}
}

// ExportSecret returns the binary secret key export of fingerprint. gpg
// (through gpg-agent and pinentry) may ask for the passphrase on the terminal.
func (g GPG) ExportSecret(ctx context.Context, fingerprint string) ([]byte, error) {
	return g.run(ctx, true, "--export-secret-keys", fingerprint)
}

// ExportPublic returns the minimal binary public key export of fingerprint:
// the keys, user ids and their latest self-signatures.
func (g GPG) ExportPublic(ctx context.Context, fingerprint string) ([]byte, error) {
	return g.run(ctx, false, "--export", "--export-options", "export-minimal", fingerprint)
}

// SecretFingerprint returns the fingerprint of the first of ids that has a
// secret key in the keyring.
func (g GPG) SecretFingerprint(ctx context.Context, ids []string) (string, error) {
	for _, id := range ids {
		out, err := g.run(ctx, false, "--batch", "--with-colons", "--list-secret-keys", id)
		if err != nil {
			continue
		}

		if fingerprint := primaryFingerprint(out); fingerprint != "" {
			return fingerprint, nil
		}
	}

	return "", fmt.Errorf("%w %s", ErrNoSecretKey, strings.Join(ids, ", "))
}

// primaryFingerprint reads the fingerprint of the first primary key in
// gpg's colon listing: the fpr record that follows the first sec record.
func primaryFingerprint(listing []byte) string {
	scanner := bufio.NewScanner(bytes.NewReader(listing))
	inPrimary := false

	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")

		switch {
		case fields[0] == "sec":
			inPrimary = true
		case fields[0] == "fpr" && inPrimary && len(fields) > 9:
			return fields[9]
		case fields[0] == "ssb":
			inPrimary = false
		}
	}

	return ""
}

func (g GPG) run(ctx context.Context, interactive bool, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer

	//nolint:gosec // the binary is the user's own gpg and the arguments are fixed flags and a key id
	cmd := exec.CommandContext(ctx, g.Binary, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if interactive {
		// A curses pinentry needs the terminal.
		cmd.Stdin = os.Stdin
		cmd.Stderr = os.Stderr
	}

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gpg %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}

	if stdout.Len() == 0 {
		return nil, fmt.Errorf("gpg %s: %w", strings.Join(args, " "), ErrEmpty)
	}

	return stdout.Bytes(), nil
}
