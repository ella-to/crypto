package crypto_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"ella.to/crypto"
)

// Naming: HMAC-SHA-512 of the parts, length-prefixed.
func TestName(t *testing.T) {
	var key, other [32]byte
	other[0] = 1
	n := crypto.Name(key, "space", "path/to/row")
	require.Len(t, n, 128)
	require.Equal(t, n, crypto.Name(key, "space", "path/to/row"))
	require.NotEqual(t, n, crypto.Name(other, "space", "path/to/row"))
	require.NotEqual(t, crypto.Name(key, "ab", "c"), crypto.Name(key, "a", "bc"))
	require.NotContains(t, n, "space")
}

// Padding: 2^n bytes, at least 512; a PIN and a paragraph look the same.
func TestPad(t *testing.T) {
	for in, want := range map[int]int{0: 512, 4: 512, 511: 512, 512: 1024, 1000: 1024, 1023: 1024, 1024: 2048, 5000: 8192} {
		require.Equal(t, want, crypto.PaddedSize(in), "size %d", in)
		data := bytes.Repeat([]byte{0}, in) // zeros, the hardest to unpad
		padded := crypto.Pad(data)
		require.Len(t, padded, want)
		got, err := crypto.Unpad(padded)
		require.NoError(t, err)
		require.Equal(t, data, got)
	}

	pin := crypto.Pad([]byte("1234"))
	paragraph := crypto.Pad([]byte(strings.Repeat("a paragraph of text. ", 20)))
	key := [32]byte{}
	a, _ := crypto.Encrypt(key, pin)
	b, _ := crypto.Encrypt(key, paragraph)
	require.Equal(t, len(a), len(b))

	for _, bad := range [][]byte{nil, make([]byte, 512), make([]byte, 600), append(make([]byte, 511), 1)} {
		_, err := crypto.Unpad(bad)
		require.ErrorIs(t, err, crypto.ErrPadding)
	}
}
