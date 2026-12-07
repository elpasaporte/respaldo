// Package qrchunk splits data into QR code payloads that carry their own
// sequence header, and joins scanned payloads back in any order.
//
// A payload is upper-case text, so a QR code holds it in alphanumeric mode:
//
//	RESPALDO:1:<kind>:<index>/<total>:<CRC-24 of all the data>:<base16 chunk>
//
// The CRC-24 of the whole data ties the chunks of one kit together, so a
// chunk from another kit, or a missing one, is found before restoring.
package qrchunk

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/elpasaporte/respaldo/internal/domain/paperkey"
)

// Prefix starts every payload; a scanned line without it is not a chunk.
const Prefix = "RESPALDO:1:"

const (
	fieldCount = 4 // kind, sequence, checksum, data
	crcDigits  = 6 // a CRC-24 in base16
)

// Kind names what a set of chunks carries.
type Kind string

const (
	// Secret chunks carry the paperkey binary data.
	Secret Kind = "S"
	// Public chunks carry the minimal public key.
	Public Kind = "P"
)

var (
	// ErrMalformed reports a payload that does not follow the format.
	ErrMalformed = errors.New("malformed QR payload")
	// ErrIncomplete reports a set with chunks missing or from different kits.
	ErrIncomplete = errors.New("incomplete set of QR codes")
)

// Split cuts data into payloads of at most size octets of data each.
func Split(kind Kind, data []byte, size int) []string {
	parts := slices.Collect(slices.Chunk(data, size))
	crc := paperkey.CRC24(data)
	payloads := make([]string, 0, len(parts))

	for i, part := range parts {
		payloads = append(payloads, fmt.Sprintf("%s%s:%d/%d:%06X:%X", Prefix, kind, i+1, len(parts), crc, part))
	}

	return payloads
}

// IsPayload reports whether a scanned line is a chunk payload.
func IsPayload(line string) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(line)), Prefix)
}

type chunk struct {
	kind  Kind
	index int
	total int
	crc   string
	data  []byte
}

// Join puts scanned payloads back together, in any order and with repeats,
// and returns the data of each kind found.
func Join(payloads []string) (map[Kind][]byte, error) {
	sets := map[Kind]map[int]chunk{}

	for _, payload := range payloads {
		c, err := parse(payload)
		if err != nil {
			return nil, err
		}

		set, ok := sets[c.kind]
		if !ok {
			set = map[int]chunk{}
			sets[c.kind] = set
		}

		for _, other := range set {
			if other.total != c.total || other.crc != c.crc {
				return nil, fmt.Errorf("%w: kind %s mixes codes from different kits", ErrIncomplete, c.kind)
			}
		}

		set[c.index] = c
	}

	out := make(map[Kind][]byte, len(sets))

	for kind, set := range sets {
		data, err := assemble(kind, set)
		if err != nil {
			return nil, err
		}

		out[kind] = data
	}

	return out, nil
}

func assemble(kind Kind, set map[int]chunk) ([]byte, error) {
	var (
		data  []byte
		first chunk
	)

	for _, c := range set {
		first = c

		break
	}

	for i := 1; i <= first.total; i++ {
		c, ok := set[i]
		if !ok {
			return nil, fmt.Errorf("%w: kind %s is missing code %d of %d", ErrIncomplete, kind, i, first.total)
		}

		data = append(data, c.data...)
	}

	if got := fmt.Sprintf("%0*X", crcDigits, paperkey.CRC24(data)); got != first.crc {
		return nil, fmt.Errorf("%w: kind %s has CRC %s, the codes say %s", ErrIncomplete, kind, got, first.crc)
	}

	return data, nil
}

func parse(payload string) (chunk, error) {
	payload = strings.ToUpper(strings.TrimSpace(payload))

	rest, ok := strings.CutPrefix(payload, Prefix)
	if !ok {
		return chunk{}, fmt.Errorf("%w: no %s prefix", ErrMalformed, Prefix)
	}

	fields := strings.Split(rest, ":")
	if len(fields) != fieldCount {
		return chunk{}, fmt.Errorf("%w: %d fields after the prefix, want %d", ErrMalformed, len(fields), fieldCount)
	}

	kind := Kind(fields[0])
	if kind != Secret && kind != Public {
		return chunk{}, fmt.Errorf("%w: unknown kind %q", ErrMalformed, kind)
	}

	index, total, err := sequence(fields[1])
	if err != nil {
		return chunk{}, err
	}

	if len(fields[2]) != crcDigits {
		return chunk{}, fmt.Errorf("%w: bad checksum %q", ErrMalformed, fields[2])
	}

	data, err := hex.DecodeString(fields[3])
	if err != nil {
		return chunk{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	return chunk{kind: kind, index: index, total: total, crc: fields[2], data: data}, nil
}

// sequence reads "<index>/<total>".
func sequence(field string) (int, int, error) {
	indexText, totalText, ok := strings.Cut(field, "/")
	index, indexErr := strconv.Atoi(indexText)
	total, totalErr := strconv.Atoi(totalText)

	if !ok || indexErr != nil || totalErr != nil || index < 1 || index > total {
		return 0, 0, fmt.Errorf("%w: bad sequence %q", ErrMalformed, field)
	}

	return index, total, nil
}
