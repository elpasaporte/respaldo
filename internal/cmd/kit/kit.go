// Package kit is the command that makes a recovery kit.
package kit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/urfave/cli/v3"

	domain "github.com/elpasaporte/respaldo/internal/domain/kit"
	"github.com/elpasaporte/respaldo/internal/infra/gpg"
	"github.com/elpasaporte/respaldo/internal/infra/pdf"
	"github.com/elpasaporte/respaldo/internal/infra/store"
)

const (
	// keyIDLength is how many trailing fingerprint digits name the default file.
	keyIDLength = 16
	// privateFile lets only the owner read the kit.
	privateFile = 0o600
)

// Command returns the kit command.
func Command() *cli.Command {
	return &cli.Command{
		Name:  "kit",
		Usage: "make a recovery kit PDF for the store's GPG key",
		Description: "Exports the secret key with gpg (gpg-agent asks for the passphrase, respaldo never sees it),\n" +
			"keeps only its secret parts in paperkey's format, and writes them, as text and as QR codes,\n" +
			"with the store's recipients, its git remote and the restore procedure to a PDF to print.",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:      "store",
				Usage:     "the password store folder",
				Value:     store.DefaultPath(),
				TakesFile: true,
			},
			&cli.StringFlag{
				Name:  "key",
				Usage: "the key to back up (default: the first root recipient with a secret key here)",
			},
			&cli.StringFlag{
				Name:      "out",
				Aliases:   []string{"o"},
				Usage:     "the PDF to write; it must not exist (default: respaldo-<key id>.pdf)",
				TakesFile: true,
			},
			&cli.StringFlag{
				Name:  "gpg",
				Usage: "the gpg binary",
				Value: "gpg",
			},
		},
		Action: run,
	}
}

func run(ctx context.Context, cmd *cli.Command) error {
	st, err := store.Read(ctx, cmd.String("store"))
	if err != nil {
		return fmt.Errorf("reading the store: %w", err)
	}

	g := gpg.New(cmd.String("gpg"))

	ids := st.Recipients[0].IDs
	if key := cmd.String("key"); key != "" {
		ids = []string{key}
	}

	fingerprint, err := g.SecretFingerprint(ctx, ids)
	if err != nil {
		return fmt.Errorf("finding the key: %w", err)
	}

	public, err := g.ExportPublic(ctx, fingerprint)
	if err != nil {
		return fmt.Errorf("exporting the public key: %w", err)
	}

	secret, err := g.ExportSecret(ctx, fingerprint)
	if err != nil {
		return fmt.Errorf("exporting the secret key: %w", err)
	}

	k, err := domain.Build(st, secret, public, time.Now())
	if err != nil {
		return fmt.Errorf("making the kit: %w", err)
	}

	out := cmd.String("out")
	if out == "" {
		out = "respaldo-" + fingerprint[max(0, len(fingerprint)-keyIDLength):] + ".pdf"
	}

	if err := write(out, k); err != nil {
		return err
	}

	report := cmd.Root().ErrWriter
	_, _ = fmt.Fprintf(report, "wrote %s for key %s\n", out, k.Fingerprint)

	if !k.Protected {
		_, _ = fmt.Fprintln(report, "warning: the key has no passphrase, so the kit alone is the key")
	}

	_, _ = fmt.Fprintln(report, "print it, then delete the file: never keep it in a cloud drive")

	return nil
}

func write(path string, k domain.Kit) (err error) {
	//nolint:gosec // the user names the file to write
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, privateFile)
	if err != nil {
		return fmt.Errorf("creating the kit: %w", err)
	}

	defer func() {
		err = errors.Join(err, file.Close())
		if err != nil {
			_ = os.Remove(path)
		}
	}()

	if err := pdf.Render(file, k); err != nil {
		return fmt.Errorf("rendering %s: %w", path, err)
	}

	return nil
}
