// Package crypto is post-quantum public-key encryption, signatures and
// symmetric encryption, built on Go's standard library:
//
//	key derivation  HKDF-SHA-512: every key from one random 256-bit root
//	encryption      AES-256-GCM: authenticated, a random nonce per write
//	sharing         ML-KEM-1024 (FIPS 203): a fresh key per message, for
//	                the holder of one private key only
//	signatures      ML-DSA-87 (FIPS 204)
//	naming          HMAC-SHA-512: a keyed hash, to name things without
//	                revealing them
//	padding         2^n bytes, at least 512: a PIN and a paragraph look
//	                the same once encrypted
//	passwords       Argon2id: 64 MiB, 3 passes, a random salt per hash
//
// ML-KEM-1024 and ML-DSA-87 are the strongest parameter sets of their
// standards (NIST category 5), the ones CNSA 2.0 requires; a 256-bit
// AES key keeps 128 bits of security against Grover's algorithm.
package crypto

import (
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"

	"ella.to/hash"
)

// ErrWrongFormat: bytes that aren't a key of this package.
var ErrWrongFormat = errors.New("wrong format")

// The algorithms, as their standards name them.
const (
	KEMName       = "ML-KEM-1024"
	SignatureName = "ML-DSA-87"
	AEADName      = "AES-256-GCM"
)

// keyVersion starts every encoded key: the suite above.
const keyVersion = 1

const (
	// RootSize is the random secret a private key is: both of its keys
	// are derived from it with HKDF-SHA-512.
	RootSize = 32

	kemPublicSize = mlkem.EncapsulationKeySize1024
	dsaPublicSize = mldsa.MLDSA87PublicKeySize

	// PublicKeySize and PrivateKeySize are the encoded keys' sizes.
	PublicKeySize  = 1 + kemPublicSize + dsaPublicSize
	PrivateKeySize = 1 + RootSize

	// SignatureSize is an ML-DSA-87 signature; SignOverhead is what Sign
	// adds to the message.
	SignatureSize = mldsa.MLDSA87SignatureSize
	SignOverhead  = SignatureSize

	// EncapsulationSize is the ML-KEM-1024 ciphertext Encapsulate returns
	// besides the key, and PublicEncryptionOverhead what PublicKey.Encrypt
	// adds to a message.
	EncapsulationSize        = mlkem.CiphertextSize1024
	PublicEncryptionOverhead = EncapsulationSize + EncryptionOverhead
)

// What each derived key is for: HKDF-SHA-512's info, so no key is ever
// used for two things.
const (
	labelKEM     = "ella.to/crypto v1 ML-KEM-1024 seed"
	labelDSA     = "ella.to/crypto v1 ML-DSA-87 seed"
	labelEncrypt = "ella.to/crypto v1 encrypt"
	labelShared  = "ella.to/crypto v1 shared key"
)

var dsaParams = mldsa.MLDSA87()

// DeriveKey is the 256-bit key for purpose, derived from root with
// HKDF-SHA-512: one random root, a key for each use.
func DeriveKey(root [32]byte, purpose string) [32]byte {
	return derive(root[:], purpose)
}

func derive(secret []byte, purpose string) (k [32]byte) {
	b, err := hkdf.Key(sha512.New, secret, nil, purpose, len(k))
	if err != nil {
		panic("crypto: HKDF-SHA-512: " + err.Error()) // only for lengths it can't make
	}
	copy(k[:], b)
	return k
}

// Signed is a signature followed by the message it signs.
type Signed []byte

// Data is the signed message (without checking the signature: Verify
// does).
func (s Signed) Data() []byte {
	if len(s) < SignatureSize {
		return nil
	}
	return s[SignatureSize:]
}

func (s Signed) String() string { return hex.EncodeToString(s) }

func (s *Signed) UnmarshalText(text []byte) error {
	rr, err := hex.DecodeString(string(text))
	if err != nil {
		return err
	}
	*s = rr
	return nil
}

func (s Signed) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// PrivateKey decrypts, decapsulates shared keys, and signs. It is one
// random 256-bit root; its ML-KEM-1024 and ML-DSA-87 keys derive from it.
type PrivateKey struct {
	root [RootSize]byte
	kem  *mlkem.DecapsulationKey1024
	dsa  *mldsa.PrivateKey
}

// PublicKey encrypts, encapsulates shared keys, and verifies signatures.
type PublicKey struct {
	kem *mlkem.EncapsulationKey1024
	dsa *mldsa.PublicKey
}

// GenerateKey makes a key pair from a fresh random root.
func GenerateKey() (*PublicKey, *PrivateKey, error) {
	var root [RootSize]byte
	rand.Read(root[:])
	priv, err := fromRoot(root)
	if err != nil {
		return nil, nil, err
	}
	return priv.PublicKey(), priv, nil
}

// fromRoot derives the private key's two keys from its root.
func fromRoot(root [RootSize]byte) (*PrivateKey, error) {
	kemSeed, err := hkdf.Key(sha512.New, root[:], nil, labelKEM, mlkem.SeedSize)
	if err != nil {
		return nil, err
	}
	k, err := mlkem.NewDecapsulationKey1024(kemSeed)
	if err != nil {
		return nil, err
	}
	dsaSeed := derive(root[:], labelDSA)
	d, err := mldsa.NewPrivateKey(dsaParams, dsaSeed[:])
	if err != nil {
		return nil, err
	}
	return &PrivateKey{root: root, kem: k, dsa: d}, nil
}

// PublicKey is the key pair's public half.
func (p *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{kem: p.kem.EncapsulationKey(), dsa: p.dsa.PublicKey()}
}

// Sign signs data with ML-DSA-87 (hedged: randomized, and safe without a
// good random source too). The result is the signature followed by data.
func (p *PrivateKey) Sign(data []byte) Signed {
	sig := p.SignDetached(data)
	out := make(Signed, 0, len(sig)+len(data))
	return append(append(out, sig...), data...)
}

// SignDetached is the ML-DSA-87 signature of data alone.
func (p *PrivateKey) SignDetached(data []byte) []byte {
	sig, err := p.dsa.Sign(nil, data, nil)
	if err != nil {
		panic("crypto: ML-DSA-87 signing failed: " + err.Error()) // only for invalid options, never given
	}
	return sig
}

// Verify reports whether signed (Sign's output) carries a valid signature
// by this key.
func (p *PublicKey) Verify(signed Signed) bool {
	if len(signed) < SignatureSize {
		return false
	}
	return p.VerifyDetached(signed[SignatureSize:], signed[:SignatureSize])
}

// VerifyDetached reports whether sig is this key's signature of data.
func (p *PublicKey) VerifyDetached(data, sig []byte) bool {
	return mldsa.Verify(p.dsa, data, sig, nil) == nil
}

// Encrypt seals data for the private key's holder only: a fresh
// ML-KEM-1024 shared secret per message, made an AES-256-GCM key with
// HKDF-SHA-512. aad (may be nil) is authenticated, not encrypted, and
// must be given again to Decrypt. Pad data first to hide its length.
func (p *PublicKey) Encrypt(data, aad []byte) ([]byte, error) {
	secret, ct := p.kem.Encapsulate()
	key := derive(secret, labelEncrypt)
	out := make([]byte, 0, EncapsulationSize+len(data)+EncryptionOverhead)
	out = append(out, ct...)
	sealed, err := Seal(&key, data, aad)
	if err != nil {
		return nil, err
	}
	return append(out, sealed...), nil
}

// Decrypt opens what PublicKey.Encrypt sealed, with the same aad.
func (p *PrivateKey) Decrypt(data, aad []byte) ([]byte, error) {
	if len(data) < PublicEncryptionOverhead {
		return nil, ErrDecryptMsg
	}
	secret, err := p.kem.Decapsulate(data[:EncapsulationSize])
	if err != nil {
		return nil, ErrDecryptMsg
	}
	key := derive(secret, labelEncrypt)
	return Open(&key, data[EncapsulationSize:], aad)
}

// Encapsulate makes a fresh 256-bit key shared with the private key's
// holder alone, and the ML-KEM-1024 ciphertext to send them; Decapsulate
// gives them the same key. Use it with Encrypt and EncryptStream.
func (p *PublicKey) Encapsulate() (shared [32]byte, encapsulation []byte, err error) {
	secret, ct := p.kem.Encapsulate()
	return derive(secret, labelShared), ct, nil
}

// Decapsulate is the key Encapsulate shared with this key. A ciphertext
// made for another key gives a different, unrelated key (ML-KEM rejects
// implicitly): what it decrypts then fails to authenticate.
func (p *PrivateKey) Decapsulate(encapsulation []byte) (shared [32]byte, err error) {
	if len(encapsulation) != EncapsulationSize {
		return shared, ErrWrongFormat
	}
	secret, err := p.kem.Decapsulate(encapsulation)
	if err != nil {
		return shared, err
	}
	return derive(secret, labelShared), nil
}

// Encode is the private key's root, after a version byte.
func (p *PrivateKey) Encode() ([]byte, error) {
	return append([]byte{keyVersion}, p.root[:]...), nil
}

// Decode reads what Encode wrote.
func (p *PrivateKey) Decode(b []byte) error {
	if len(b) != PrivateKeySize || b[0] != keyVersion {
		return ErrWrongFormat
	}
	k, err := fromRoot([RootSize]byte(b[1:]))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrWrongFormat, err)
	}
	*p = *k
	return nil
}

func (p *PrivateKey) String() string {
	encode, _ := p.Encode()
	return hex.EncodeToString(encode)
}

func (p *PrivateKey) UnmarshalText(text []byte) error {
	data, err := hex.DecodeString(string(text))
	if err != nil {
		return err
	}
	return p.Decode(data)
}

func (p *PrivateKey) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// Hash is the SHA-256 of the encoded public key: a short name for it.
func (p *PublicKey) Hash() (hashed hash.Hash, err error) {
	data, err := p.Encode()
	if err != nil {
		return
	}
	return hash.FromBytes(data), nil
}

// Equal reports whether both are the same key.
func (p *PublicKey) Equal(q *PublicKey) bool {
	a, _ := p.Encode()
	b, _ := q.Encode()
	return subtle.ConstantTimeCompare(a, b) == 1
}

// Encode is the encryption key and the verifying key, after a version byte.
func (p *PublicKey) Encode() ([]byte, error) {
	out := make([]byte, 0, PublicKeySize)
	out = append(out, keyVersion)
	out = append(out, p.kem.Bytes()...)
	return append(out, p.dsa.Bytes()...), nil
}

// Decode reads what Encode wrote.
func (p *PublicKey) Decode(b []byte) error {
	if len(b) != PublicKeySize || b[0] != keyVersion {
		return ErrWrongFormat
	}
	k, err := mlkem.NewEncapsulationKey1024(b[1 : 1+kemPublicSize])
	if err != nil {
		return fmt.Errorf("%w: %v", ErrWrongFormat, err)
	}
	d, err := mldsa.NewPublicKey(dsaParams, b[1+kemPublicSize:])
	if err != nil {
		return fmt.Errorf("%w: %v", ErrWrongFormat, err)
	}
	p.kem, p.dsa = k, d
	return nil
}

func (p *PublicKey) String() string {
	encode, _ := p.Encode()
	return hex.EncodeToString(encode)
}

func (p *PublicKey) UnmarshalText(text []byte) error {
	data, err := hex.DecodeString(string(text))
	if err != nil {
		return err
	}
	return p.Decode(data)
}

func (p *PublicKey) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// ParsePublicKey reads a public key's hex string.
func ParsePublicKey(in string) (*PublicKey, error) {
	key := &PublicKey{}
	if err := key.UnmarshalText([]byte(in)); err != nil {
		return nil, err
	}
	return key, nil
}

// ParsePrivateKey reads a private key's hex string.
func ParsePrivateKey(in string) (*PrivateKey, error) {
	key := &PrivateKey{}
	if err := key.UnmarshalText([]byte(in)); err != nil {
		return nil, err
	}
	return key, nil
}
