# CLAUDE.md

respaldo is a Go CLI that makes a printable recovery kit (PDF) for a gopass store's GPG key, and restores the key from it. The layout follows the `go-projects` skill: `cmd/respaldo`, `internal/cmd` (urfave/cli v3), `internal/domain` (pure: `paperkey`, `qrchunk`, `kit`), `internal/infra` (`gpg`, `store`, `pdf`).

## Commands

```bash
just ci      # lint, test -race, tidy check, build: what CI runs
just test
just lint
```

## Rules

- **The passphrase never passes through respaldo.** Keys are read with `gpg --export-secret-keys` and gpg-agent's pinentry asks; do not add a passphrase flag, prompt or loopback mode to the code. Tests set loopback in their own temporary `gpg.conf`.
- **The paper-key text stays in paperkey's format** (`internal/domain/paperkey`): version 0 binary, 22 octets per line, a CRC-24 per line and one for the whole block. It is meant to stay readable by the `paperkey` program.
- **The QR payload format is versioned** (`RESPALDO:1:<kind>:<i>/<n>:<crc>:<hex>`). Printed kits live for years: change it only with a new version number, and keep reading the old one.
- **`kit.Build` proves the kit restores** before anything is written; keep that check.
- **No secret in a public repository.** Never commit a key, a kit PDF, a real `.gpg-id`, an email address, a remote URL with a token, or output from a real store; `.gitignore` refuses `*.pdf`, `*.gpg`, `*.asc`. Tests make their own keys and stores in temporary folders.
- gpg-agent's socket path is limited to about 100 octets, so the gpg test uses `os.MkdirTemp` and not `t.TempDir()`.
