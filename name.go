package crypto

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// KeyedHash is HMAC-SHA-512 of parts under key: the same parts give the
// same hash, which says nothing about them to anyone without the key.
// Each part is length-prefixed, so ("ab", "c") and ("a", "bc") differ.
func KeyedHash(key [32]byte, parts ...[]byte) [64]byte {
	m := hmac.New(sha512.New, key[:])
	var n [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		m.Write(n[:])
		m.Write(p)
	}
	return [64]byte(m.Sum(nil))
}

// Name is KeyedHash of parts as hex: a name for a row, a file or a key
// (from its space and path, say) that reveals neither.
func Name(key [32]byte, parts ...string) string {
	b := make([][]byte, len(parts))
	for i, p := range parts {
		b[i] = []byte(p)
	}
	h := KeyedHash(key, b...)
	return hex.EncodeToString(h[:])
}

// MinPadded is the smallest padded size.
const MinPadded = 512

// ErrPadding: data Pad didn't make.
var ErrPadding = errors.New("crypto: not padded by Pad")

// PaddedSize is the size Pad makes n bytes: the smallest power of two
// that holds them and the padding's marker, at least MinPadded.
func PaddedSize(n int) int {
	size := MinPadded
	for size < n+1 {
		size *= 2
	}
	return size
}

// Pad pads data to PaddedSize (ISO/IEC 7816-4: a 0x80 byte, then zeros),
// so that encrypted, a PIN and a paragraph look the same. Pad before
// Encrypt; Unpad after Decrypt.
func Pad(data []byte) []byte {
	out := make([]byte, PaddedSize(len(data)))
	copy(out, data)
	out[len(data)] = 0x80
	return out
}

// Unpad is the data Pad padded.
func Unpad(padded []byte) ([]byte, error) {
	if len(padded) < MinPadded || len(padded)&(len(padded)-1) != 0 {
		return nil, ErrPadding
	}
	i := len(padded) - 1
	for i >= 0 && padded[i] == 0 {
		i--
	}
	if i < 0 || padded[i] != 0x80 {
		return nil, ErrPadding
	}
	return padded[:i], nil
}
