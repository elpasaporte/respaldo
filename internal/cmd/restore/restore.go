// Package restore is the command that rebuilds a secret key from a kit.
package restore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/respaldo/internal/domain/kit"
)

const (
	// stdio names standard input or output in place of a file.
	stdio = "-"
	// privateFile lets only the owner read the key.
	privateFile = 0o600
)

// Command returns the restore command.
func Command() *cli.Command {
	return &cli.Command{
		Name:  "restore",
		Usage: "rebuild the secret key from the scanned codes or the typed paper key",
		Description: "Reads the text of the scanned QR codes, one per line in any order, or the numbered\n" +
			"paper-key lines typed back, adds the secret parts to the public key, and writes a secret\n" +
			"key for gpg --import. The public key comes from the kit's P codes or from --public.",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:      "in",
				Aliases:   []string{"i"},
				Usage:     "the scanned or typed text (- for standard input)",
				Value:     stdio,
				TakesFile: true,
			},
			&cli.StringFlag{
				Name:      "public",
				Usage:     "the public key, binary or armored (default: the kit's P codes)",
				TakesFile: true,
			},
			&cli.StringFlag{
				Name:      "out",
				Aliases:   []string{"o"},
				Usage:     "where to write the secret key; it must not exist (- for standard output)",
				Value:     stdio,
				TakesFile: true,
			},
			&cli.BoolFlag{
				Name:  "binary",
				Usage: "write the key in binary instead of ASCII armor",
			},
		},
		Action: run,
	}
}

func run(_ context.Context, cmd *cli.Command) error {
	scanned, err := readInput(cmd.String("in"), cmd.Root().Reader)
	if err != nil {
		return err
	}

	var public []byte

	if path := cmd.String("public"); path != "" {
		public, err = readPublic(path)
		if err != nil {
			return err
		}
	}

	key, err := kit.Restore(string(scanned), public)
	if err != nil {
		return fmt.Errorf("restoring the key: %w", err)
	}

	if !cmd.Bool("binary") {
		key, err = armored(key)
		if err != nil {
			return err
		}
	}

	return writeOutput(cmd.String("out"), cmd.Root().Writer, key)
}

func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == stdio {
		data, err := io.ReadAll(stdin)
		if err != nil {
			return nil, fmt.Errorf("reading standard input: %w", err)
		}

		return data, nil
	}

	data, err := os.ReadFile(path) //nolint:gosec // the user names the file to read
	if err != nil {
		return nil, fmt.Errorf("reading the scanned text: %w", err)
	}

	return data, nil
}

// readPublic reads a public key file and removes its ASCII armor if it has one.
func readPublic(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the user names the file to read
	if err != nil {
		return nil, fmt.Errorf("reading the public key: %w", err)
	}

	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN")) {
		return data, nil
	}

	block, err := armor.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("reading the armored public key: %w", err)
	}

	data, err = io.ReadAll(block.Body)
	if err != nil {
		return nil, fmt.Errorf("reading the armored public key: %w", err)
	}

	return data, nil
}

func armored(key []byte) ([]byte, error) {
	var out bytes.Buffer

	w, err := armor.Encode(&out, "PGP PRIVATE KEY BLOCK", nil)
	if err != nil {
		return nil, fmt.Errorf("armoring the key: %w", err)
	}

	if _, err := w.Write(key); err != nil {
		return nil, fmt.Errorf("armoring the key: %w", err)
	}

	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("armoring the key: %w", err)
	}

	out.WriteByte('\n')

	return out.Bytes(), nil
}

func writeOutput(path string, stdout io.Writer, key []byte) (err error) {
	if path == stdio {
		if _, err := stdout.Write(key); err != nil {
			return fmt.Errorf("writing the key: %w", err)
		}

		return nil
	}

	//nolint:gosec // the user names the file to write
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, privateFile)
	if err != nil {
		return fmt.Errorf("creating %s: %w", path, err)
	}

	defer func() {
		err = errors.Join(err, file.Close())
	}()

	if _, err := file.Write(key); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}

	return nil
}
