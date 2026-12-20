package pkcs12

import (
	"errors"
	"fmt"
)

const (
	berMaxDepth          = 64
	tagOctetString       = 0x04
	tagConstructedOctets = 0x24
	tagConstructedBit    = 0x20
)

var errBERTruncated = errors.New("BER: truncated data")

// berToDER re-encodes a BER structure as DER: indefinite lengths become
// definite and constructed OCTET STRINGs are flattened into primitive ones.
// The content of primitive values is copied unchanged, so the PKCS#12 MAC
// (computed over the authenticated content octets) still verifies.
func berToDER(data []byte) ([]byte, error) {
	out, rest, err := convertBERElement(data, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("BER: %d trailing bytes after top-level element", len(rest))
	}
	return out, nil
}

func convertBERElement(data []byte, depth int) (out []byte, rest []byte, err error) {
	if depth > berMaxDepth {
		return nil, nil, errors.New("BER: nesting too deep")
	}

	tag, data, err := readBERTag(data)
	if err != nil {
		return nil, nil, err
	}
	constructed := tag[0]&tagConstructedBit != 0

	length, indefinite, data, err := readBERLength(data)
	if err != nil {
		return nil, nil, err
	}
	if indefinite && !constructed {
		return nil, nil, errors.New("BER: indefinite length on primitive element")
	}

	if !constructed {
		if length > len(data) {
			return nil, nil, errBERTruncated
		}
		return encodeDER(tag, data[:length]), data[length:], nil
	}

	var content []byte
	if indefinite {
		for {
			if len(data) < 2 {
				return nil, nil, errBERTruncated
			}
			if data[0] == 0 && data[1] == 0 {
				data = data[2:]
				break
			}
			var child []byte
			child, data, err = convertBERElement(data, depth+1)
			if err != nil {
				return nil, nil, err
			}
			content = append(content, child...)
		}
	} else {
		if length > len(data) {
			return nil, nil, errBERTruncated
		}
		inner := data[:length]
		data = data[length:]
		for len(inner) > 0 {
			var child []byte
			child, inner, err = convertBERElement(inner, depth+1)
			if err != nil {
				return nil, nil, err
			}
			content = append(content, child...)
		}
	}

	if len(tag) == 1 && tag[0] == tagConstructedOctets {
		octets, err := concatOctetStrings(content)
		if err != nil {
			return nil, nil, err
		}
		return encodeDER([]byte{tagOctetString}, octets), data, nil
	}

	return encodeDER(tag, content), data, nil
}

// concatOctetStrings joins the DER-encoded OCTET STRING segments of a
// flattened constructed OCTET STRING.
func concatOctetStrings(segments []byte) ([]byte, error) {
	octets := []byte{}
	for len(segments) > 0 {
		if segments[0] != tagOctetString {
			return nil, fmt.Errorf("BER: unexpected tag 0x%02x in constructed OCTET STRING", segments[0])
		}
		length, _, rest, err := readBERLength(segments[1:])
		if err != nil {
			return nil, err
		}
		if length > len(rest) {
			return nil, errBERTruncated
		}
		octets = append(octets, rest[:length]...)
		segments = rest[length:]
	}
	return octets, nil
}

func readBERTag(data []byte) (tag []byte, rest []byte, err error) {
	if len(data) == 0 {
		return nil, nil, errBERTruncated
	}
	n := 1
	if data[0]&0x1f == 0x1f {
		for {
			if n >= len(data) {
				return nil, nil, errBERTruncated
			}
			n++
			if data[n-1]&0x80 == 0 {
				break
			}
		}
	}
	return data[:n], data[n:], nil
}

func readBERLength(data []byte) (length int, indefinite bool, rest []byte, err error) {
	if len(data) == 0 {
		return 0, false, nil, errBERTruncated
	}
	first := data[0]
	data = data[1:]
	if first < 0x80 {
		return int(first), false, data, nil
	}
	if first == 0x80 {
		return 0, true, data, nil
	}
	n := int(first & 0x7f)
	if n > 4 || n > len(data) {
		return 0, false, nil, errors.New("BER: invalid length")
	}
	for _, b := range data[:n] {
		length = length<<8 | int(b)
	}
	if length < 0 {
		return 0, false, nil, errors.New("BER: invalid length")
	}
	return length, false, data[n:], nil
}

func encodeDER(tag, content []byte) []byte {
	out := make([]byte, 0, len(tag)+5+len(content))
	out = append(out, tag...)
	out = appendDERLength(out, len(content))
	return append(out, content...)
}

func appendDERLength(out []byte, length int) []byte {
	if length < 0x80 {
		return append(out, byte(length))
	}
	var buf [4]byte
	n := 0
	for l := length; l > 0; l >>= 8 {
		n++
	}
	for i := n - 1; i >= 0; i-- {
		buf[n-1-i] = byte(length >> (8 * i))
	}
	out = append(out, 0x80|byte(n))
	return append(out, buf[:n]...)
}
