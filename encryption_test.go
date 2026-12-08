package crypto_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"

	"ella.to/crypto"
)

func newKey(t testing.TB) [32]byte {
	var key [32]byte
	_, err := rand.Read(key[:])
	require.NoError(t, err)
	return key
}

func TestEncryptDecrypt(t *testing.T) {
	key, other := newKey(t), newKey(t)
	for _, size := range []int{0, 1, 100, 4096, 1 << 20} {
		data := make([]byte, size)
		rand.Read(data)

		sealed, err := crypto.Encrypt(key, data)
		require.NoError(t, err)
		require.Len(t, sealed, size+crypto.EncryptionOverhead)

		got, err := crypto.Decrypt(key, sealed)
		require.NoError(t, err)
		require.True(t, bytes.Equal(data, got))

		_, err = crypto.Decrypt(other, sealed)
		require.ErrorIs(t, err, crypto.ErrDecryptMsg)
	}

	a, _ := crypto.Encrypt(key, []byte("same"))
	b, _ := crypto.Encrypt(key, []byte("same"))
	require.NotEqual(t, a, b, "a random nonce per message")
}

func TestDecryptErrors(t *testing.T) {
	key := newKey(t)
	sealed, err := crypto.Encrypt(key, []byte("hello"))
	require.NoError(t, err)

	for i := range sealed {
		changed := append([]byte{}, sealed...)
		changed[i] ^= 0x80
		_, err := crypto.Decrypt(key, changed)
		require.ErrorIs(t, err, crypto.ErrDecryptMsg, "byte %d changed", i)
	}
	_, err = crypto.Decrypt(key, sealed[:crypto.EncryptionOverhead-1])
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	_, err = crypto.Decrypt(key, nil)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func TestSealOpenAAD(t *testing.T) {
	key := newKey(t)
	sealed, err := crypto.Seal(&key, []byte("data"), []byte("bound to this"))
	require.NoError(t, err)
	got, err := crypto.Open(&key, sealed, []byte("bound to this"))
	require.NoError(t, err)
	require.Equal(t, "data", string(got))
	_, err = crypto.Open(&key, sealed, []byte("something else"))
	require.ErrorIs(t, err, crypto.ErrDecryptMsg)
	_, err = crypto.Open(&key, sealed, nil)
	require.ErrorIs(t, err, crypto.ErrDecryptMsg)
}

func TestAppend(t *testing.T) {
	key := newKey(t)
	dst := make([]byte, 3, 3+5+crypto.EncryptionOverhead)
	copy(dst, "abc")
	out, err := crypto.EncryptAppend(dst, &key, []byte("hello"))
	require.NoError(t, err)
	require.Equal(t, "abc", string(out[:3]))
	require.Equal(t, &dst[:1][0], &out[:1][0], "no allocation when dst has room")

	plain, err := crypto.DecryptAppend([]byte("xyz"), &key, out[3:])
	require.NoError(t, err)
	require.Equal(t, "xyzhello", string(plain))

	bad := append([]byte{}, out[3:]...)
	bad[len(bad)-1] ^= 1
	same, err := crypto.DecryptAppend([]byte("xyz"), &key, bad)
	require.ErrorIs(t, err, crypto.ErrDecryptMsg)
	require.Equal(t, "xyz", string(same))
	_, err = crypto.DecryptAppend(nil, &key, []byte("short"))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func encryptStream(t *testing.T, key [32]byte, bs int, data []byte) []byte {
	t.Helper()
	var enc bytes.Buffer
	n, err := crypto.EncryptStream(key, bs, &enc, bytes.NewReader(data))
	require.NoError(t, err)
	require.EqualValues(t, len(data), n)
	return enc.Bytes()
}

func decryptStream(key [32]byte, bs int, enc []byte) ([]byte, error) {
	var dec bytes.Buffer
	_, err := crypto.DecryptStream(key, bs, &dec, bytes.NewReader(enc))
	return dec.Bytes(), err
}

func TestStream(t *testing.T) {
	key := newKey(t)
	const bs = 64
	for _, size := range []int{0, 1, 63, 64, 65, 128, 1000, 4096 + 17} {
		data := make([]byte, size)
		rand.Read(data)
		enc := encryptStream(t, key, bs, data)

		// a header, then one block per bs bytes; an empty stream still
		// has its (empty) last block
		blocks := max(1, (size+bs-1)/bs)
		require.Equal(t, crypto.StreamHeaderSize+size+blocks*crypto.StreamOverhead, len(enc), "size %d", size)

		got, err := decryptStream(key, bs, enc)
		require.NoError(t, err, "size %d", size)
		require.True(t, bytes.Equal(data, got), "size %d", size)

		// short reads don't change the framing
		var dec bytes.Buffer
		_, err = crypto.DecryptStream(key, bs, &dec, iotest.OneByteReader(bytes.NewReader(enc)))
		require.NoError(t, err)
		require.True(t, bytes.Equal(data, dec.Bytes()))
		var enc2 bytes.Buffer
		_, err = crypto.EncryptStream(key, bs, &enc2, iotest.HalfReader(bytes.NewReader(data)))
		require.NoError(t, err)
		require.Equal(t, len(enc), enc2.Len())
	}
}

// A stream can't be reordered, cut short, spliced with another, or read
// with the wrong key or block size.
func TestStreamTampering(t *testing.T) {
	key := newKey(t)
	const bs = 16
	block := bs + crypto.StreamOverhead
	data := bytes.Repeat([]byte("0123456789abcdef"), 4) // four full blocks
	enc := encryptStream(t, key, bs, data)
	body := enc[crypto.StreamHeaderSize:]
	require.Len(t, body, 4*block)

	swapped := append([]byte{}, enc...)
	b := swapped[crypto.StreamHeaderSize:]
	tmp := append([]byte{}, b[:block]...)
	copy(b[:block], b[block:2*block])
	copy(b[block:2*block], tmp)
	_, err := decryptStream(key, bs, swapped)
	require.ErrorIs(t, err, crypto.ErrDecryptMsg, "reordered")

	_, err = decryptStream(key, bs, enc[:len(enc)-block])
	require.ErrorIs(t, err, crypto.ErrDecryptMsg, "the last block dropped")
	_, err = decryptStream(key, bs, enc[:len(enc)-5])
	require.ErrorIs(t, err, crypto.ErrDecryptMsg, "cut inside the last block")
	_, err = decryptStream(key, bs, enc[:crypto.StreamHeaderSize])
	require.ErrorIs(t, err, crypto.ErrTruncated, "the header alone")
	_, err = decryptStream(key, bs, enc[:10])
	require.ErrorIs(t, err, crypto.ErrTruncated, "less than a header")

	other := encryptStream(t, key, bs, data)
	spliced := append(append([]byte{}, enc[:crypto.StreamHeaderSize+block]...), other[crypto.StreamHeaderSize+block:]...)
	_, err = decryptStream(key, bs, spliced)
	require.ErrorIs(t, err, crypto.ErrDecryptMsg, "blocks from another stream")

	_, err = decryptStream(key, bs, append(append([]byte{}, enc...), enc[crypto.StreamHeaderSize:crypto.StreamHeaderSize+block]...))
	require.ErrorIs(t, err, crypto.ErrDecryptMsg, "a block appended after the last")

	_, err = decryptStream(newKey(t), bs, enc)
	require.ErrorIs(t, err, crypto.ErrDecryptMsg, "the wrong key")
	_, err = decryptStream(key, 32, enc)
	require.ErrorIs(t, err, crypto.ErrDecryptMsg, "the wrong block size")

	_, err = crypto.EncryptStream(key, 0, io.Discard, bytes.NewReader(data))
	require.Error(t, err)
}

type failingReader struct{ after int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("disk on fire")
	}
	n := min(len(p), f.after)
	f.after -= n
	return n, nil
}

func TestStreamReadError(t *testing.T) {
	_, err := crypto.EncryptStream(newKey(t), 64, io.Discard, &failingReader{after: 100})
	require.ErrorContains(t, err, "disk on fire")
}
