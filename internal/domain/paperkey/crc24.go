package paperkey

const (
	crc24Init = 0xB704CE
	crc24Poly = 0x1864CFB
	crc24Mask = 0xFFFFFF
	crc24Top  = 0x1000000
	crcShift  = 16 // an octet enters at the top of the 24-bit register
)

// CRC24 returns the OpenPGP CRC-24 (RFC 9580, section 6.1) of data, which is
// the checksum paperkey prints at the end of each line and of the whole block.
func CRC24(data []byte) uint32 {
	crc := uint32(crc24Init)

	for _, b := range data {
		crc ^= uint32(b) << crcShift

		for range 8 {
			crc <<= 1
			if crc&crc24Top != 0 {
				crc ^= crc24Poly
			}
		}
	}

	return crc & crc24Mask
}
