package paperkey

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// BytesPerLine is how many octets each base16 line holds: paperkey's default
// for a 78 column page.
const BytesPerLine = 22

// formatHelp is paperkey's own description of the format, printed above the
// data so the paper explains itself without any program.
const formatHelp = `# File format:
# a) 1 octet:  Version of the paperkey format (currently 0).
# b) 1 octet:  OpenPGP key or subkey version (4, 5 or 6)
# c) n octets: Key fingerprint (20 octets for a version 4 key or subkey,
#              32 octets for version 5 and 6)
# d) 2 octets: 16-bit big endian length of the following secret data
# e) n octets: Secret data: a partial OpenPGP secret key or subkey packet,
#              starting with the string-to-key usage octet and continuing
#              until the end of the packet.
# Repeat fields b through e as needed to cover all subkeys.
#
# To recover a secret key without using any program, use the key
# fingerprint to match an existing public key packet with the
# corresponding secret data from the paper key.  Next, append this secret
# data to the public key packet.  Finally, switch the public key packet tag
# from 6 to 5 (14 to 7 for subkeys).  This will recreate the original secret
# key or secret subkey packet.  Repeat as needed for all public key or subkey
# packets in the public key.  All other packets (user IDs, signatures, etc.)
# may simply be copied from the public key.
#
# Each base16 line ends with a CRC-24 of that line.
# The entire block of data ends with a CRC-24 of the entire block of data.
`

// FormatText prints paperkey data as numbered base16 lines, each ending with
// the CRC-24 of its octets, and a last line with the CRC-24 of all of them.
func FormatText(fingerprint string, data []byte) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Secret portions of key %s\n", fingerprint)
	b.WriteString("# Base16 data in paperkey's format, made by respaldo\n#\n")
	b.WriteString(formatHelp)
	b.WriteString("\n")

	line := 0
	for chunk := range slices.Chunk(data, BytesPerLine) {
		line++
		fmt.Fprintf(&b, "%3d: ", line)

		for _, octet := range chunk {
			fmt.Fprintf(&b, "%02X ", octet)
		}

		fmt.Fprintf(&b, "%06X\n", CRC24(chunk))
	}

	fmt.Fprintf(&b, "%3d: %06X\n", line+1, CRC24(data))

	return b.String()
}

// ParseText reads the lines FormatText prints, as typed back from paper.
// Comments, blank lines and anything that does not start with a line number
// are skipped; every line and the whole block are checked against their
// CRC-24, so a typing mistake names its line.
func ParseText(text string) ([]byte, error) {
	var (
		data     []byte
		checksum []byte
	)

	scanner := bufio.NewScanner(strings.NewReader(text))
	number := 0

	for scanner.Scan() {
		n, fields, ok := numberedLine(scanner.Text())
		if !ok {
			continue
		}

		var err error

		number++
		if n != number || checksum != nil {
			return nil, fmt.Errorf("%w: line %d comes where line %d should", ErrMalformed, n, number)
		}

		if len(fields) == 1 {
			checksum, err = decodeCRC(fields[0])
		} else {
			var octets []byte

			octets, err = decodeLine(fields)
			data = append(data, octets...)
		}

		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading paper text: %w", err)
	}

	if checksum == nil {
		return nil, fmt.Errorf("%w: no checksum line at the end", ErrMalformed)
	}

	if got, want := CRC24(data), crcValue(checksum); got != want {
		return nil, fmt.Errorf("%w: the whole block has CRC %06X, the paper says %06X", ErrMalformed, got, want)
	}

	return data, nil
}

// numberedLine splits "  12: AB CD ... CRC" into its number and fields, and
// reports false for any other line.
func numberedLine(line string) (int, []string, bool) {
	label, rest, ok := strings.Cut(strings.TrimSpace(line), ":")
	if !ok {
		return 0, nil, false
	}

	n, err := strconv.Atoi(label)
	if err != nil {
		return 0, nil, false
	}

	fields := strings.Fields(rest)

	return n, fields, len(fields) > 0
}

// decodeLine decodes the octets of one line and checks them against the
// line's CRC-24, which is its last field.
func decodeLine(fields []string) ([]byte, error) {
	crc, err := decodeCRC(fields[len(fields)-1])
	if err != nil {
		return nil, err
	}

	octets, err := hex.DecodeString(strings.Join(fields[:len(fields)-1], ""))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	if got, want := CRC24(octets), crcValue(crc); got != want {
		return nil, fmt.Errorf("%w: CRC %06X, the paper says %06X", ErrMalformed, got, want)
	}

	return octets, nil
}

func decodeCRC(field string) ([]byte, error) {
	crc, err := hex.DecodeString(field)
	if err != nil || len(crc) != 3 {
		return nil, fmt.Errorf("%w: bad checksum %q", ErrMalformed, field)
	}

	return crc, nil
}

func crcValue(b []byte) uint32 {
	return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
}
