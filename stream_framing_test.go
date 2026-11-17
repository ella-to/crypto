package crypto_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"

	"ella.to/crypto"
)

// Short reads must not change the block framing (CRY-B1).
func TestStreamShortReads(t *testing.T) {
	var key [32]byte
	_, _ = io.ReadFull(rand.Reader, key[:])

	for _, size := range []int{0, 1, 63, 64, 65, 1000, 4096 + 17} {
		data := make([]byte, size)
		_, _ = io.ReadFull(rand.Reader, data)

		var enc bytes.Buffer
		_, err := crypto.EncryptStream(key, 64, &enc, iotest.OneByteReader(bytes.NewReader(data)))
		require.NoError(t, err)

		// framing must match a full-read source: one sealed block per 64 bytes
		blocks := (size + 63) / 64
		require.Equal(t, size+blocks*crypto.EncryptionOverhead, enc.Len(), "size %d", size)

		var dec bytes.Buffer
		_, err = crypto.DecryptStream(key, 64, &dec, iotest.OneByteReader(bytes.NewReader(enc.Bytes())))
		require.NoError(t, err)
		require.True(t, bytes.Equal(data, dec.Bytes()), "size %d", size)

		dec.Reset()
		_, err = crypto.DecryptStream(key, 64, &dec, iotest.HalfReader(bytes.NewReader(enc.Bytes())))
		require.NoError(t, err)
		require.True(t, bytes.Equal(data, dec.Bytes()), "size %d", size)
	}
}
