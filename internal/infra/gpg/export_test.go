package gpg

// PrimaryFingerprint exposes primaryFingerprint to the tests.
func PrimaryFingerprint(listing []byte) string {
	return primaryFingerprint(listing)
}
