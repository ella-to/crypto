package crypto

import (
	"crypto/rand"
	"errors"
	"io"

	"golang.org/x/crypto/nacl/box"
)

var ErrDecryptMsg = errors.New("failed to decrypt message")

const (
	nonceSize          = 24
	EncryptionOverhead = nonceSize + box.Overhead
)

// EncryptAppend seals data with key and appends nonce||ciphertext to dst.
// It allocates only when dst lacks capacity for the sealed message.
func EncryptAppend(dst []byte, key *[32]byte, data []byte) ([]byte, error) {
	var nonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return dst, err
	}

	dst = grow(dst, len(data)+EncryptionOverhead)
	dst = append(dst, nonce[:]...)
	return box.SealAfterPrecomputation(dst, data, &nonce, key), nil
}

// DecryptAppend opens a message produced by EncryptAppend (or Encrypt) and
// appends the plaintext to dst. On failure dst is returned unchanged.
func DecryptAppend(dst []byte, key *[32]byte, data []byte) ([]byte, error) {
	if len(data) < EncryptionOverhead {
		return dst, io.ErrUnexpectedEOF
	}

	var nonce [nonceSize]byte
	copy(nonce[:], data[:nonceSize])

	out, ok := box.OpenAfterPrecomputation(grow(dst, len(data)-EncryptionOverhead), data[nonceSize:], &nonce, key)
	if !ok {
		return dst, ErrDecryptMsg
	}

	return out, nil
}

func Encrypt(key [32]byte, data []byte) ([]byte, error) {
	out, err := EncryptAppend(make([]byte, 0, len(data)+EncryptionOverhead), &key, data)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func Decrypt(key [32]byte, data []byte) ([]byte, error) {
	if len(data) < EncryptionOverhead {
		return nil, io.ErrUnexpectedEOF
	}
	out, err := DecryptAppend(make([]byte, 0, len(data)-EncryptionOverhead), &key, data)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func EncryptStream(key [32]byte, blockSize int, w io.Writer, r io.Reader) (int64, error) {
	return helperStreamEncDec(&key, blockSize, blockSize+EncryptionOverhead, EncryptAppend, w, r)
}

func DecryptStream(key [32]byte, blockSize int, w io.Writer, r io.Reader) (int64, error) {
	return helperStreamEncDec(&key, blockSize+EncryptionOverhead, blockSize, DecryptAppend, w, r)
}

// helperStreamEncDec reads inSize blocks from r, transforms each with fn and
// writes the result to w. The input and output buffers are allocated once
// and reused for every block.
func helperStreamEncDec(key *[32]byte, inSize, outSize int, fn func([]byte, *[32]byte, []byte) ([]byte, error), w io.Writer, r io.Reader) (int64, error) {
	buffer := make([]byte, inSize+outSize)
	in, out := buffer[:inSize:inSize], buffer[inSize:inSize]

	var total int64

	for {
		// Blocks are sealed independently without a length prefix, so every
		// block except the last must be exactly blockSize bytes. io.ReadFull
		// keeps that framing intact for sources that return short reads.
		n, err := io.ReadFull(r, in)
		if n > 0 {
			total += int64(n)

			data, ferr := fn(out[:0], key, in[:n])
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

// grow ensures dst has room for n more bytes.
func grow(dst []byte, n int) []byte {
	if cap(dst)-len(dst) >= n {
		return dst
	}
	nb := make([]byte, len(dst), len(dst)+n)
	copy(nb, dst)
	return nb
}
