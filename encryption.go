package crypto

import (
	"crypto/rand"
	"errors"
	"io"

	"golang.org/x/crypto/nacl/box"
)

var ErrDecryptMsg = errors.New("failed to decrypt message")

const (
	EncryptionOverhead = 24 + box.Overhead
)

func Encrypt(key [32]byte, data []byte) ([]byte, error) {
	var nonce [24]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}

	// Pre-allocate result slice with exact size needed
	result := make([]byte, 24, len(data)+EncryptionOverhead)
	copy(result, nonce[:])

	// Append encrypted data directly to the result slice
	result = box.SealAfterPrecomputation(result, data, &nonce, &key)
	return result, nil
}

func Decrypt(key [32]byte, data []byte) ([]byte, error) {
	if len(data) < EncryptionOverhead {
		return nil, io.ErrUnexpectedEOF
	}

	var nonce [24]byte
	copy(nonce[:], data[:24])

	out, ok := box.OpenAfterPrecomputation(nil, data[24:], &nonce, &key)
	if !ok {
		return nil, ErrDecryptMsg
	}

	return out, nil
}

func EncryptStream(key [32]byte, blockSize int, w io.Writer, r io.Reader) (int64, error) {
	return helperStreamEncDec(key, blockSize, Encrypt, w, r)
}

func DecryptStream(key [32]byte, blockSize int, w io.Writer, r io.Reader) (int64, error) {
	return helperStreamEncDec(key, blockSize+EncryptionOverhead, Decrypt, w, r)
}

func helperStreamEncDec(key [32]byte, blockSize int, fn func([32]byte, []byte) ([]byte, error), w io.Writer, r io.Reader) (int64, error) {
	buffer := make([]byte, blockSize)

	var total int64

	for {
		// Blocks are sealed independently without a length prefix, so every
		// block except the last must be exactly blockSize bytes. io.ReadFull
		// keeps that framing intact for sources that return short reads.
		n, err := io.ReadFull(r, buffer)
		if n > 0 {
			total += int64(n)

			data, ferr := fn(key, buffer[:n])
			if ferr != nil {
				return total, ferr
			}

			if _, werr := w.Write(data); werr != nil {
				return total, werr
			}
		}

		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}
