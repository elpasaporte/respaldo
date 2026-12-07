// Package cmd builds respaldo's command tree.
package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/carlmjohnson/versioninfo"
	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/respaldo/internal/cmd/kit"
	"github.com/elpasaporte/respaldo/internal/cmd/restore"
)

// Command returns the root command.
func Command() *cli.Command {
	return &cli.Command{
		Name:    "respaldo",
		Usage:   "a printable recovery kit for a gopass store's GPG key",
		Version: versioninfo.Short(),
		Commands: []*cli.Command{
			kit.Command(),
			restore.Command(),
		},
	}
}

// Execute runs respaldo with the process arguments and exits non-zero on error.
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)

	err := Command().Run(ctx, os.Args)

	stop()

	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "respaldo:", err)

		os.Exit(1)
	}
}
