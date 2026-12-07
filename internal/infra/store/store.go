// Package store reads what a recovery kit records about a gopass store: its
// .gpg-id recipients and its git remotes. It never reads an entry.
package store

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/elpasaporte/respaldo/internal/domain/kit"
)

// ErrNoGPGID reports a folder that is not a store: it has no .gpg-id.
var ErrNoGPGID = errors.New("no .gpg-id at the root: not a password store")

// DefaultPath returns where gopass keeps its root store: $PASSWORD_STORE_DIR,
// else ~/.local/share/gopass/stores/root.
func DefaultPath() string {
	if dir := os.Getenv("PASSWORD_STORE_DIR"); dir != "" {
		return dir
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}

	return filepath.Join(home, ".local", "share", "gopass", "stores", "root")
}

// Read returns the store at path: the recipients of every .gpg-id, the root
// first, and its git remotes with any password taken out of their URLs.
func Read(ctx context.Context, path string) (kit.Store, error) {
	recipients, err := readRecipients(path)
	if err != nil {
		return kit.Store{}, err
	}

	if len(recipients) == 0 || recipients[0].Folder != "" {
		return kit.Store{}, fmt.Errorf("%s: %w", path, ErrNoGPGID)
	}

	remotes, err := readRemotes(ctx, path)
	if err != nil {
		return kit.Store{}, err
	}

	return kit.Store{Path: path, Remotes: remotes, Recipients: recipients}, nil
}

func readRecipients(root string) ([]kit.Recipients, error) {
	var out []kit.Recipients

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if entry.IsDir() && entry.Name() == ".git" {
			return filepath.SkipDir
		}

		if entry.IsDir() || entry.Name() != ".gpg-id" {
			return nil
		}

		ids, err := readGPGID(path)
		if err != nil {
			return err
		}

		folder, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return fmt.Errorf("naming the folder of %s: %w", path, err)
		}

		if folder == "." {
			folder = ""
		}

		out = append(out, kit.Recipients{Folder: filepath.ToSlash(folder), IDs: ids})

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading the recipients of %s: %w", root, err)
	}

	return out, nil
}

// readGPGID returns the key ids of one .gpg-id file, without comments.
func readGPGID(path string) ([]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path comes from walking the store the user named
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var ids []string

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			ids = append(ids, line)
		}
	}

	return ids, nil
}

func readRemotes(ctx context.Context, path string) ([]kit.Remote, error) {
	if _, err := os.Stat(filepath.Join(path, ".git")); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}

	//nolint:gosec // git reads the store folder the user named; the other arguments are fixed
	cmd := exec.CommandContext(ctx, "git", "-C", path, "config", "--get-regexp", `^remote\..*\.url$`)

	out, err := cmd.Output()
	if err != nil {
		// git config exits with 1 when nothing matches: the store has no remote.
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok && exitErr.ExitCode() == 1 {
			return nil, nil
		}

		return nil, fmt.Errorf("reading the git remotes of %s: %w", path, err)
	}

	var remotes []kit.Remote

	for line := range strings.Lines(string(out)) {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}

		name := strings.TrimSuffix(strings.TrimPrefix(key, "remote."), ".url")
		remotes = append(remotes, kit.Remote{Name: name, URL: redact(value)})
	}

	return remotes, nil
}

// redact drops the user information of an https remote: a token in a URL
// must not end up on paper. scp-like remotes (git@host:path) carry none.
func redact(remote string) string {
	u, err := url.Parse(remote)
	if err != nil || u.User == nil || u.Scheme == "" {
		return remote
	}

	if _, hasPassword := u.User.Password(); hasPassword {
		u.User = url.User(u.User.Username())
	}

	return u.String()
}
