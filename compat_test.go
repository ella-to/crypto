package crypto_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/nacl/box"

	"ella.to/crypto"
)

// legacyEncrypt and legacyDecrypt are the original implementations, kept to
// prove the wire format does not change.
func legacyEncrypt(key [32]byte, data []byte) []byte {
	var nonce [24]byte
	_, _ = io.ReadFull(rand.Reader, nonce[:])
	result := make([]byte, 24, len(data)+crypto.EncryptionOverhead)
	copy(result, nonce[:])
	return box.SealAfterPrecomputation(result, data, &nonce, &key)
}

func legacyDecrypt(key [32]byte, data []byte) ([]byte, bool) {
	var nonce [24]byte
	copy(nonce[:], data[:24])
	return box.OpenAfterPrecomputation(nil, data[24:], &nonce, &key)
}

func TestFormatCompatibility(t *testing.T) {
	var key [32]byte
	_, _ = io.ReadFull(rand.Reader, key[:])

	for _, size := range []int{0, 1, 100, 4096} {
		data := make([]byte, size)
		_, _ = io.ReadFull(rand.Reader, data)

		// new -> legacy
		enc, err := crypto.Encrypt(key, data)
		require.NoError(t, err)
		require.Len(t, enc, size+crypto.EncryptionOverhead)
		out, ok := legacyDecrypt(key, enc)
		require.True(t, ok)
		require.True(t, bytes.Equal(data, out))

		// legacy -> new
		out, err = crypto.Decrypt(key, legacyEncrypt(key, data))
		require.NoError(t, err)
		require.True(t, bytes.Equal(data, out))

		// append variants keep the prefix
		prefix := []byte("prefix")
		enc2, err := crypto.EncryptAppend(append([]byte(nil), prefix...), &key, data)
		require.NoError(t, err)
		require.Equal(t, prefix, enc2[:len(prefix)])
		dec2, err := crypto.DecryptAppend(append([]byte(nil), prefix...), &key, enc2[len(prefix):])
		require.NoError(t, err)
		require.Equal(t, prefix, dec2[:len(prefix)])
		require.True(t, bytes.Equal(data, dec2[len(prefix):]))
	}
}

func TestStreamCompatibility(t *testing.T) {
	var key [32]byte
	_, _ = io.ReadFull(rand.Reader, key[:])
	data := make([]byte, 10_000)
	_, _ = io.ReadFull(rand.Reader, data)

	// legacy stream encoding: independent legacyEncrypt per 1024-byte block
	var legacy bytes.Buffer
	for off := 0; off < len(data); off += 1024 {
		legacy.Write(legacyEncrypt(key, data[off:min(off+1024, len(data))]))
	}

	var dec bytes.Buffer
	_, err := crypto.DecryptStream(key, 1024, &dec, bytes.NewReader(legacy.Bytes()))
	require.NoError(t, err)
	require.True(t, bytes.Equal(data, dec.Bytes()))

	var enc bytes.Buffer
	_, err = crypto.EncryptStream(key, 1024, &enc, bytes.NewReader(data))
	require.NoError(t, err)
	encBytes := enc.Bytes()
	var plain []byte
	for off := 0; off < len(encBytes); off += 1024 + crypto.EncryptionOverhead {
		out, ok := legacyDecrypt(key, encBytes[off:min(off+1024+crypto.EncryptionOverhead, len(encBytes))])
		require.True(t, ok)
		plain = append(plain, out...)
	}
	require.True(t, bytes.Equal(data, plain))
}

func TestDecryptAppendErrors(t *testing.T) {
	var key [32]byte
	_, err := crypto.DecryptAppend(nil, &key, make([]byte, crypto.EncryptionOverhead-1))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	_, err = crypto.DecryptAppend(nil, &key, make([]byte, crypto.EncryptionOverhead+5))
	require.ErrorIs(t, err, crypto.ErrDecryptMsg)
}
