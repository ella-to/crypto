package crypto_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"ella.to/crypto"
)

func TestEncryptDecrypt(t *testing.T) {
	t.Parallel()

	pub1, prv1, err := crypto.GenerateKey()
	assert.NoError(t, err)

	pub2, prv2, err := crypto.GenerateKey()
	assert.NoError(t, err)

	shared1 := prv1.SharedKey(pub2)
	shared2 := prv2.SharedKey(pub1)

	assert.Equal(t, shared1, shared2)

	plaintext := []byte("hello world")

	ciphertext, err := crypto.Encrypt(shared1, plaintext)
	assert.NoError(t, err)

	decrypted, err := crypto.Decrypt(shared2, ciphertext)
	assert.NoError(t, err)

	assert.Equal(t, plaintext, decrypted)
}

func TestEncryptDecryptStream(t *testing.T) {
	t.Parallel()

	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	assert.NoError(t, err)

	plaintext := []byte("hello world")
	plaintextReader := bytes.NewReader(plaintext)

	var encrypted bytes.Buffer

	total, err := crypto.EncryptStream(key, 5, &encrypted, plaintextReader)
	assert.NoError(t, err)
	assert.Equal(t, int64(len(plaintext)), total)
	assert.NotEqual(t, plaintext, encrypted.Bytes())

	var plaintextBuffer bytes.Buffer
	total, err = crypto.DecryptStream(key, 5, &plaintextBuffer, &encrypted)
	assert.NoError(t, err)
	assert.Equal(t, int64(131), total)
	assert.Equal(t, plaintext, plaintextBuffer.Bytes())
}

func TestEncryptDecryptEmptyData(t *testing.T) {
	t.Parallel()

	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	require.NoError(t, err)

	plaintext := []byte{}

	ciphertext, err := crypto.Encrypt(key, plaintext)
	require.NoError(t, err)
	assert.Equal(t, crypto.EncryptionOverhead, len(ciphertext))

	decrypted, err := crypto.Decrypt(key, ciphertext)
	require.NoError(t, err)
	assert.Empty(t, decrypted)
}

func TestEncryptDecryptLargeData(t *testing.T) {
	t.Parallel()

	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	require.NoError(t, err)

	// Test with 1MB of data
	plaintext := make([]byte, 1024*1024)
	_, err = io.ReadFull(rand.Reader, plaintext)
	require.NoError(t, err)

	ciphertext, err := crypto.Encrypt(key, plaintext)
	require.NoError(t, err)
	assert.Equal(t, len(plaintext)+crypto.EncryptionOverhead, len(ciphertext))

	decrypted, err := crypto.Decrypt(key, ciphertext)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decrypted)
}

func TestDecryptErrorCases(t *testing.T) {
	t.Parallel()

	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	require.NoError(t, err)

	t.Run("too short data", func(t *testing.T) {
		shortData := make([]byte, crypto.EncryptionOverhead-1)
		_, err := crypto.Decrypt(key, shortData)
		assert.Equal(t, io.ErrUnexpectedEOF, err)
	})

	t.Run("corrupted ciphertext", func(t *testing.T) {
		plaintext := []byte("hello world")
		ciphertext, err := crypto.Encrypt(key, plaintext)
		require.NoError(t, err)

		// Corrupt the ciphertext
		ciphertext[len(ciphertext)-1] ^= 0xFF

		_, err = crypto.Decrypt(key, ciphertext)
		assert.Equal(t, crypto.ErrDecryptMsg, err)
	})

	t.Run("wrong key", func(t *testing.T) {
		var wrongKey [32]byte
		_, err := io.ReadFull(rand.Reader, wrongKey[:])
		require.NoError(t, err)

		plaintext := []byte("hello world")
		ciphertext, err := crypto.Encrypt(key, plaintext)
		require.NoError(t, err)

		_, err = crypto.Decrypt(wrongKey, ciphertext)
		assert.Equal(t, crypto.ErrDecryptMsg, err)
	})
}

func TestEncryptStreamWithDifferentBlockSizes(t *testing.T) {
	t.Parallel()

	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	require.NoError(t, err)

	plaintext := []byte("hello world from encryption stream test with various block sizes")

	blockSizes := []int{1, 5, 10, 32, 64, 100}

	for _, blockSize := range blockSizes {
		t.Run(fmt.Sprintf("blockSize_%d", blockSize), func(t *testing.T) {
			plaintextReader := bytes.NewReader(plaintext)
			var encrypted bytes.Buffer

			total, err := crypto.EncryptStream(key, blockSize, &encrypted, plaintextReader)
			require.NoError(t, err)
			assert.Equal(t, int64(len(plaintext)), total)

			var decryptedBuffer bytes.Buffer
			_, err = crypto.DecryptStream(key, blockSize, &decryptedBuffer, &encrypted)
			require.NoError(t, err)
			assert.Equal(t, plaintext, decryptedBuffer.Bytes())
		})
	}
}

func TestEncryptStreamEmptyInput(t *testing.T) {
	t.Parallel()

	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	require.NoError(t, err)

	plaintextReader := bytes.NewReader([]byte{})
	var encrypted bytes.Buffer

	total, err := crypto.EncryptStream(key, 10, &encrypted, plaintextReader)
	require.NoError(t, err)
	assert.Equal(t, int64(0), total)
	assert.Equal(t, 0, encrypted.Len())

	var decryptedBuffer bytes.Buffer
	total, err = crypto.DecryptStream(key, 10, &decryptedBuffer, &encrypted)
	require.NoError(t, err)
	assert.Equal(t, int64(0), total)
	assert.Equal(t, 0, decryptedBuffer.Len())
}

func TestEncryptStreamLargeData(t *testing.T) {
	t.Parallel()

	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	require.NoError(t, err)

	// Test with 100KB of data
	plaintext := make([]byte, 100*1024)
	_, err = io.ReadFull(rand.Reader, plaintext)
	require.NoError(t, err)

	plaintextReader := bytes.NewReader(plaintext)
	var encrypted bytes.Buffer

	total, err := crypto.EncryptStream(key, 1024, &encrypted, plaintextReader)
	require.NoError(t, err)
	assert.Equal(t, int64(len(plaintext)), total)

	var decryptedBuffer bytes.Buffer
	_, err = crypto.DecryptStream(key, 1024, &decryptedBuffer, &encrypted)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decryptedBuffer.Bytes())
}

func TestEncryptStreamReadError(t *testing.T) {
	t.Parallel()

	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	require.NoError(t, err)

	// Create a reader that will return an error
	errorReader := &erroringReader{maxReads: 2}
	var encrypted bytes.Buffer

	_, err = crypto.EncryptStream(key, 10, &encrypted, errorReader)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "forced error")
}

func TestDecryptStreamCorruptedData(t *testing.T) {
	t.Parallel()

	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	require.NoError(t, err)

	// Create some encrypted data first
	plaintext := []byte("hello world")
	plaintextReader := bytes.NewReader(plaintext)
	var encrypted bytes.Buffer

	_, err = crypto.EncryptStream(key, 5, &encrypted, plaintextReader)
	require.NoError(t, err)

	// Corrupt the encrypted data
	encryptedBytes := encrypted.Bytes()
	if len(encryptedBytes) > 0 {
		encryptedBytes[len(encryptedBytes)-1] ^= 0xFF
	}

	corruptedReader := bytes.NewReader(encryptedBytes)
	var decryptedBuffer bytes.Buffer

	_, err = crypto.DecryptStream(key, 5, &decryptedBuffer, corruptedReader)
	assert.Error(t, err)
}

// Helper type for testing read errors
type erroringReader struct {
	reads    int
	maxReads int
}

func (e *erroringReader) Read(p []byte) (n int, err error) {
	if e.reads >= e.maxReads {
		return 0, errors.New("forced error")
	}
	e.reads++

	// Return some data for the first few reads
	if len(p) > 0 {
		p[0] = byte(e.reads)
		return 1, nil
	}
	return 0, nil
}
