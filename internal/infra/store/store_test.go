package store_test

import (
	"cmp"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/elpasaporte/respaldo/internal/domain/kit"
	"github.com/elpasaporte/respaldo/internal/infra/store"
)

func TestRead(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write(t, filepath.Join(dir, ".gpg-id"), "# the owner\nAAAA1111\n\nBBBB2222 # a laptop\n")
	write(t, filepath.Join(dir, "team", ".gpg-id"), "CCCC3333\n")
	write(t, filepath.Join(dir, "team", "entry.gpg"), "not read")

	if _, err := exec.LookPath("git"); err == nil {
		git(t, dir, "init", "--quiet")
		git(t, dir, "remote", "add", "origin", "https://someone:a-token@example.invalid/store.git")
		git(t, dir, "remote", "add", "backup", "git@example.invalid:me/store.git")
	}

	got, err := store.Read(t.Context(), dir)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	wantRecipients := []kit.Recipients{
		{Folder: "", IDs: []string{"AAAA1111", "BBBB2222"}},
		{Folder: "team", IDs: []string{"CCCC3333"}},
	}
	if !slices.EqualFunc(got.Recipients, wantRecipients, func(a, b kit.Recipients) bool {
		return a.Folder == b.Folder && slices.Equal(a.IDs, b.IDs)
	}) {
		t.Fatalf("Recipients = %+v, want %+v", got.Recipients, wantRecipients)
	}

	if len(got.Remotes) == 0 {
		t.Skip("git is not installed: the remotes are not checked")
	}

	wantRemotes := []kit.Remote{
		{Name: "backup", URL: "git@example.invalid:me/store.git"},
		{Name: "origin", URL: "https://someone@example.invalid/store.git"},
	}
	slices.SortFunc(got.Remotes, func(a, b kit.Remote) int { return cmp.Compare(a.Name, b.Name) })

	if !slices.Equal(got.Remotes, wantRemotes) {
		t.Fatalf("Remotes = %+v, want %+v (with the token taken out)", got.Remotes, wantRemotes)
	}
}

func TestReadNotAStore(t *testing.T) {
	t.Parallel()

	if _, err := store.Read(t.Context(), t.TempDir()); !errors.Is(err, store.ErrNoGPGID) {
		t.Fatalf("Read error = %v, want ErrNoGPGID", err)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()

	//nolint:gosec // fixed test arguments
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}
