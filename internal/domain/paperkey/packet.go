package paperkey

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// OpenPGP packet tags that paperkey cares about.
const (
	TagSecretKey    byte = 5
	TagPublicKey    byte = 6
	TagSecretSubkey byte = 7
	TagPublicSubkey byte = 14
)

// Header octets and length limits of RFC 9580, section 4.2.
const (
	tagMarker      = 0x80 // set in every packet tag octet
	newFormat      = 0x40 // set in a new-format tag octet
	newTagMask     = 0x3F
	oldTagShift    = 2
	oldTagMask     = 0x0F
	oldLengthMask  = 0x03
	oneOctetLimit  = 192  // lengths below this take one octet
	twoOctetLimit  = 8384 // lengths below this take two octets
	partialStart   = 224  // first octets from here to 254 are partial lengths
	fiveOctetFirst = 255  // first octet of a five-octet length
	maxHeaderSize  = 6    // tag octet and a five-octet length
	twoOctets      = 2
	fourOctets     = 4
	fiveOctets     = 5
	octetBits      = 8
)

// ErrTruncated reports a packet whose header or body runs past the input.
var ErrTruncated = errors.New("truncated OpenPGP packet")

// ErrUnsupportedPacket reports a packet header this package does not read,
// such as a partial body length, which never appears in a key.
var ErrUnsupportedPacket = errors.New("unsupported OpenPGP packet header")

// Packet is one raw OpenPGP packet: its tag and its body, without the header.
type Packet struct {
	Tag  byte
	Body []byte
}

// ReadPackets splits a binary (not armored) OpenPGP stream into packets.
// It accepts both the old and the new header format.
func ReadPackets(data []byte) ([]Packet, error) {
	var packets []Packet

	for len(data) > 0 {
		pkt, rest, err := readPacket(data)
		if err != nil {
			return nil, err
		}

		packets = append(packets, pkt)
		data = rest
	}

	return packets, nil
}

func readPacket(data []byte) (Packet, []byte, error) {
	first := data[0]
	if first&tagMarker == 0 {
		return Packet{}, nil, fmt.Errorf("%w: octet 0x%02x is not a packet tag", ErrUnsupportedPacket, first)
	}

	var (
		tag    byte
		length int
		header int
		err    error
	)

	if first&newFormat != 0 {
		tag = first & newTagMask
		length, header, err = newLength(data[1:])
	} else {
		tag = (first >> oldTagShift) & oldTagMask
		length, header, err = oldLength(first&oldLengthMask, data[1:])
	}

	if err != nil {
		return Packet{}, nil, err
	}

	start := 1 + header
	if len(data) < start+length {
		return Packet{}, nil, ErrTruncated
	}

	return Packet{Tag: tag, Body: data[start : start+length]}, data[start+length:], nil
}

// newLength reads a new-format length and returns it with its own size.
func newLength(data []byte) (int, int, error) {
	if len(data) == 0 {
		return 0, 0, ErrTruncated
	}

	switch first := int(data[0]); {
	case first < oneOctetLimit:
		return first, 1, nil
	case first < partialStart:
		if len(data) < twoOctets {
			return 0, 0, ErrTruncated
		}

		return (first-oneOctetLimit)<<octetBits + int(data[1]) + oneOctetLimit, twoOctets, nil
	case first == fiveOctetFirst:
		if len(data) < fiveOctets {
			return 0, 0, ErrTruncated
		}

		return int(binary.BigEndian.Uint32(data[1:])), fiveOctets, nil
	default:
		return 0, 0, fmt.Errorf("%w: partial body length", ErrUnsupportedPacket)
	}
}

// oldLength reads an old-format length of the given length type.
func oldLength(lengthType byte, data []byte) (int, int, error) {
	var size int

	switch lengthType {
	case 0:
		size = 1
	case 1:
		size = twoOctets
	case twoOctets: // length type 2 is a four-octet length
		size = fourOctets
	default:
		return 0, 0, fmt.Errorf("%w: indeterminate length", ErrUnsupportedPacket)
	}

	if len(data) < size {
		return 0, 0, ErrTruncated
	}

	length := 0
	for _, b := range data[:size] {
		length = length<<octetBits | int(b)
	}

	return length, size, nil
}

// Bytes encodes the packet with a new-format header.
func (p Packet) Bytes() []byte {
	length := len(p.Body)
	out := make([]byte, 0, length+maxHeaderSize)
	out = append(out, tagMarker|newFormat|p.Tag)

	switch {
	case length < oneOctetLimit:
		out = append(out, byte(length))
	case length < twoOctetLimit:
		length -= oneOctetLimit
		out = binary.BigEndian.AppendUint16(out, uint16(length+oneOctetLimit<<octetBits))
	default:
		out = append(out, fiveOctetFirst)
		out = binary.BigEndian.AppendUint32(out, uint32(length)) //nolint:gosec // a body never reaches 4 GiB
	}

	return append(out, p.Body...)
}
