package kit

import (
	"fmt"
	"strings"
)

// Procedure returns the numbered restore steps printed on the kit.
func (k Kit) Procedure() []string {
	compact := strings.ReplaceAll(k.Fingerprint, " ", "")

	steps := []string{
		"Install GnuPG, git and gopass, and respaldo from https://github.com/elpasaporte/respaldo. " +
			"The paper-key pages follow paperkey's format.",
		"Scan every QR code of this kit with any QR reader, in any order, and save what it reads in one text file, " +
			"one code per line (for example scanned.txt). If a secret code (S) does not scan, type the numbered lines " +
			"of the paper-key pages into the same file instead: each line ends with a checksum, " +
			"so a typing mistake names its line.",
		"Rebuild the secret key: respaldo restore --in scanned.txt --out secret.asc. " +
			"The public-key codes (P) carry the public key. Without them, add --public with the public key from " +
			"the store's .public-keys folder or from a key server.",
		"Import the key and trust it: gpg --import secret.asc, then gpg --edit-key " + compact +
			" trust, and choose 5 (ultimate).",
	}

	if k.Protected {
		steps = append(steps, "The key is protected by the passphrase it had when this kit was made. "+
			"gpg asks for that passphrase on first use; this kit does not hold it.")
	} else {
		steps = append(steps, "WARNING: the key had no passphrase when this kit was made. "+
			"This paper alone is the key; set a passphrase now: gpg --edit-key "+compact+" passwd.")
	}

	steps = append(steps, k.cloneStep(),
		"Check the store: gopass ls, then gopass show on one entry.",
		"Delete scanned.txt and secret.asc (shred them where you can). Keep this kit offline, as before.",
	)

	return steps
}

func (k Kit) cloneStep() string {
	if len(k.Store.Remotes) == 0 {
		return "The store had no git remote when this kit was made: restore its folder from your own copy."
	}

	return fmt.Sprintf("Clone the password store: gopass clone %s.", k.Store.Remotes[0].URL)
}
