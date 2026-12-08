package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
)

var (
	// ErrDecryptMsg: the key is wrong, or the data was changed.
	ErrDecryptMsg = errors.New("failed to decrypt message")
	// ErrTruncated: a stream ends before its last block.
	ErrTruncated = errors.New("the stream ends before its last block: it was cut short")
)

const (
	nonceSize = 12
	tagSize   = 16

	// EncryptionOverhead is what Encrypt adds to a message: the random
	// nonce and the authentication tag.
	EncryptionOverhead = nonceSize + tagSize

	// StreamHeaderSize starts a stream (its salt), and StreamOverhead is
	// what each block of a stream adds: its nonce and tag.
	StreamHeaderSize = 32
	StreamOverhead   = EncryptionOverhead
)

// newAEAD is AES-256-GCM with a random 96-bit nonce per message, prepended
// to the ciphertext. Random nonces keep a key good for about 2^32
// messages; use a key per stream (EncryptStream does) for more.
func newAEAD(key *[32]byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

// Seal encrypts data with key and authenticates aad with it (aad may be
// nil); Open needs the same aad.
func Seal(key *[32]byte, data, aad []byte) ([]byte, error) {
	a, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return a.Seal(make([]byte, 0, len(data)+EncryptionOverhead), nil, data, aad), nil
}

// Open decrypts what Seal sealed, with the same aad.
func Open(key *[32]byte, sealed, aad []byte) ([]byte, error) {
	if len(sealed) < EncryptionOverhead {
		return nil, io.ErrUnexpectedEOF
	}
	a, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	out, err := a.Open(make([]byte, 0, len(sealed)-EncryptionOverhead), nil, sealed, aad)
	if err != nil {
		return nil, ErrDecryptMsg
	}
	return out, nil
}

// EncryptAppend seals data with key and appends nonce||ciphertext||tag to
// dst. It allocates only when dst lacks capacity for the sealed message.
func EncryptAppend(dst []byte, key *[32]byte, data []byte) ([]byte, error) {
	a, err := newAEAD(key)
	if err != nil {
		return dst, err
	}
	return a.Seal(grow(dst, len(data)+EncryptionOverhead), nil, data, nil), nil
}

// DecryptAppend opens a message produced by EncryptAppend (or Encrypt) and
// appends the plaintext to dst. On failure dst is returned unchanged.
func DecryptAppend(dst []byte, key *[32]byte, data []byte) ([]byte, error) {
	if len(data) < EncryptionOverhead {
		return dst, io.ErrUnexpectedEOF
	}
	a, err := newAEAD(key)
	if err != nil {
		return dst, err
	}
	out, err := a.Open(grow(dst, len(data)-EncryptionOverhead), nil, data, nil)
	if err != nil {
		return dst, ErrDecryptMsg
	}
	return out, nil
}

// Encrypt seals data with a 32-byte key (AES-256-GCM).
func Encrypt(key [32]byte, data []byte) ([]byte, error) {
	return Seal(&key, data, nil)
}

// Decrypt opens what Encrypt sealed.
func Decrypt(key [32]byte, data []byte) ([]byte, error) {
	return Open(&key, data, nil)
}

// EncryptStream encrypts r to w in blocks of blockSize bytes, for data too
// big to hold in memory, and returns how many bytes it read. It writes a
// random salt, from which a key for this stream alone is derived
// (HKDF-SHA-512), then each block sealed with AES-256-GCM under a random
// nonce, its number and whether it is the last authenticated with it:
// blocks can't be reordered, dropped or taken from another stream, and a
// stream cut short is refused. Each block adds StreamOverhead bytes;
// DecryptStream needs the same blockSize.
func EncryptStream(key [32]byte, blockSize int, w io.Writer, r io.Reader) (int64, error) {
	if blockSize <= 0 {
		return 0, errors.New("crypto: the block size must be positive")
	}
	salt := make([]byte, StreamHeaderSize)
	rand.Read(salt)
	a, err := streamAEAD(&key, salt)
	if err != nil {
		return 0, err
	}
	if _, err := w.Write(salt); err != nil {
		return 0, err
	}
	cur, next := make([]byte, blockSize), make([]byte, blockSize)
	out := make([]byte, 0, blockSize+StreamOverhead)
	var ad [9]byte
	var total int64
	n, eof, err := fill(r, cur)
	for counter := uint64(0); ; counter++ {
		if err != nil {
			return total, err
		}
		total += int64(n)
		last, m := eof, 0
		if !last {
			if m, eof, err = fill(r, next); err != nil {
				return total, err
			}
			last = m == 0 && eof
		}
		blockAD(&ad, counter, last)
		out = a.Seal(out[:0], nil, cur[:n], ad[:])
		if _, err := w.Write(out); err != nil {
			return total, err
		}
		if last {
			return total, nil
		}
		cur, next, n = next, cur, m
	}
}

// DecryptStream decrypts what EncryptStream wrote, with the same key and
// blockSize, and returns how many bytes it read. A changed, reordered or
// shortened stream is refused, but the blocks before the damage have been
// written to w by then: treat w's contents as good only without an error.
func DecryptStream(key [32]byte, blockSize int, w io.Writer, r io.Reader) (int64, error) {
	if blockSize <= 0 {
		return 0, errors.New("crypto: the block size must be positive")
	}
	salt := make([]byte, StreamHeaderSize)
	if n, err := io.ReadFull(r, salt); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return int64(n), ErrTruncated
		}
		return int64(n), err
	}
	a, err := streamAEAD(&key, salt)
	if err != nil {
		return StreamHeaderSize, err
	}
	size := blockSize + StreamOverhead
	cur, next := make([]byte, size), make([]byte, size)
	out := make([]byte, 0, blockSize)
	var ad [9]byte
	total := int64(StreamHeaderSize)
	n, eof, err := fill(r, cur)
	for counter := uint64(0); ; counter++ {
		if err != nil {
			return total, err
		}
		total += int64(n)
		if n < StreamOverhead {
			return total, ErrTruncated
		}
		last, m := eof, 0
		if !last {
			if m, eof, err = fill(r, next); err != nil {
				return total, err
			}
			last = m == 0 && eof
		}
		blockAD(&ad, counter, last)
		pt, err := a.Open(out[:0], nil, cur[:n], ad[:])
		if err != nil {
			return total, ErrDecryptMsg
		}
		if _, err := w.Write(pt); err != nil {
			return total, err
		}
		if last {
			return total, nil
		}
		cur, next, n = next, cur, m
	}
}

// streamAEAD is AES-256-GCM, random nonces, under the stream's own key.
func streamAEAD(key *[32]byte, salt []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha512.New, key[:], salt, "ella.to/crypto v1 stream", 32)
	if err != nil {
		return nil, err
	}
	return newAEAD((*[32]byte)(k))
}

// blockAD is what a block's tag authenticates besides it: its number, and
// 1 for the last block.
func blockAD(ad *[9]byte, counter uint64, last bool) {
	binary.BigEndian.PutUint64(ad[:8], counter)
	ad[8] = 0
	if last {
		ad[8] = 1
	}
}

// fill reads until p is full or r ends; eof says it ended.
func fill(r io.Reader, p []byte) (n int, eof bool, err error) {
	n, err = io.ReadFull(r, p)
	switch {
	case err == nil:
		return n, false, nil
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return n, true, nil
	}
	return n, false, err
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
