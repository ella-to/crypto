package crypto

// The building blocks PrivateKey and PublicKey are made of, for programs
// that keep their own key schedule and wire format and need them to stay
// what they are, byte for byte:
//
//	SigningKey          ML-DSA-87 from a seed, signing with a context
//	DecapsulationKey    ML-KEM-1024 from a seed, and its own shared secret
//	HKDF                HKDF-SHA-512 with a salt, any length
//	MAC                 HMAC-SHA-512 over raw bytes
//	Argon2idKey         Argon2id's raw key, with the caller's cost
//
// Prefer GenerateKey, Seal, DeriveKey and HashPassword when starting
// fresh: they make these choices for you.

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha512"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// ErrSignature: a signature that doesn't verify.
var ErrSignature = errors.New("crypto: bad signature")

const (
	// SigningSeedSize is the seed an ML-DSA-87 key is made from (FIPS 204's ξ).
	SigningSeedSize = mldsa.PrivateKeySize
	// SigningPublicKeySize is an encoded ML-DSA-87 public key.
	SigningPublicKeySize = mldsa.MLDSA87PublicKeySize
	// DecapsulationSeedSize is the seed an ML-KEM-1024 key is made from
	// (FIPS 203's d || z).
	DecapsulationSeedSize = mlkem.SeedSize
	// EncapsulationKeySize is an encoded ML-KEM-1024 public key.
	EncapsulationKeySize = mlkem.EncapsulationKeySize1024
	// MaxContext is the longest ML-DSA context string.
	MaxContext = 255
)

// SigningKey is an ML-DSA-87 private key.
type SigningKey struct{ k *mldsa.PrivateKey }

// NewSigningKey is the ML-DSA-87 key made from seed (SigningSeedSize
// bytes): the same seed always gives the same key.
func NewSigningKey(seed []byte) (*SigningKey, error) {
	if len(seed) != SigningSeedSize {
		return nil, fmt.Errorf("%w: ML-DSA-87 seed is %d bytes, want %d", ErrWrongFormat, len(seed), SigningSeedSize)
	}
	k, err := mldsa.NewPrivateKey(dsaParams, seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWrongFormat, err)
	}
	return &SigningKey{k}, nil
}

// PublicKey is the encoded public key (SigningPublicKeySize bytes).
func (k *SigningKey) PublicKey() []byte { return k.k.PublicKey().Bytes() }

// SignContext signs data for context (an ML-DSA context string, at most
// MaxContext bytes), hedged: randomized, and safe without a good random
// source too. A signature verifies only for the context it was made for,
// so one made for a purpose can never pass for another.
func (k *SigningKey) SignContext(data []byte, context string) ([]byte, error) {
	if len(context) > MaxContext {
		return nil, fmt.Errorf("%w: ML-DSA context is %d bytes, at most %d", ErrWrongFormat, len(context), MaxContext)
	}
	return k.k.Sign(nil, data, &mldsa.Options{Context: context})
}

// VerifyContext checks sig, made by SignContext for context, against an
// encoded ML-DSA-87 public key: ErrWrongFormat for a key that doesn't
// parse, ErrSignature for a signature that doesn't verify.
func VerifyContext(publicKey, data, sig []byte, context string) error {
	pk, err := mldsa.NewPublicKey(dsaParams, publicKey)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrWrongFormat, err)
	}
	if mldsa.Verify(pk, data, sig, &mldsa.Options{Context: context}) != nil {
		return ErrSignature
	}
	return nil
}

// CheckSigningPublicKey rejects bytes that aren't an ML-DSA-87 public key.
func CheckSigningPublicKey(publicKey []byte) error {
	if _, err := mldsa.NewPublicKey(dsaParams, publicKey); err != nil {
		return fmt.Errorf("%w: %v", ErrWrongFormat, err)
	}
	return nil
}

// DecapsulationKey is an ML-KEM-1024 private key.
type DecapsulationKey struct{ k *mlkem.DecapsulationKey1024 }

// NewDecapsulationKey is the ML-KEM-1024 key made from seed
// (DecapsulationSeedSize bytes): the same seed always gives the same key.
func NewDecapsulationKey(seed []byte) (*DecapsulationKey, error) {
	k, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWrongFormat, err)
	}
	return &DecapsulationKey{k}, nil
}

// EncapsulationKey is the encoded public key (EncapsulationKeySize bytes).
func (k *DecapsulationKey) EncapsulationKey() []byte { return k.k.EncapsulationKey().Bytes() }

// DecapsulateSecret is ML-KEM-1024's own 32-byte shared secret from a
// ciphertext EncapsulateSecret made for this key, with nothing derived
// from it (PrivateKey.Decapsulate derives a key; this doesn't). Like
// ML-KEM itself, a ciphertext for another key gives an unrelated secret.
func (k *DecapsulationKey) DecapsulateSecret(ciphertext []byte) ([]byte, error) {
	s, err := k.k.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWrongFormat, err)
	}
	return s, nil
}

// EncapsulateSecret makes a fresh ML-KEM-1024 shared secret for the holder
// of an encoded public key, and the ciphertext (EncapsulationSize bytes)
// that gives it to them. Derive keys from the secret (HKDF); don't use it
// as one.
func EncapsulateSecret(encapsulationKey []byte) (secret, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey1024(encapsulationKey)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrWrongFormat, err)
	}
	secret, ciphertext = ek.Encapsulate()
	return secret, ciphertext, nil
}

// CheckEncapsulationKey rejects bytes that aren't an ML-KEM-1024 public key.
func CheckEncapsulationKey(encapsulationKey []byte) error {
	if _, err := mlkem.NewEncapsulationKey1024(encapsulationKey); err != nil {
		return fmt.Errorf("%w: %v", ErrWrongFormat, err)
	}
	return nil
}

// HKDF is n bytes of HKDF-SHA-512 from secret, with salt (may be nil) and
// info: DeriveKey with a salt, and any length up to 255×64 bytes.
func HKDF(secret, salt []byte, info string, n int) ([]byte, error) {
	return hkdf.Key(sha512.New, secret, salt, info, n)
}

// MAC is HMAC-SHA-512 under key of data's parts, one after another (not
// length-prefixed, unlike KeyedHash: separate the parts yourself when
// their lengths vary).
func MAC(key []byte, data ...[]byte) []byte {
	m := hmac.New(sha512.New, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

// Argon2idKey is an n-byte key stretched from password with Argon2id
// (RFC 9106) at the given cost: passes over memoryKiB KiB, in threads
// lanes. HashPassword stores and checks a password; this derives a key
// from one, for a program that keeps its own salt and cost (and should
// keep them at least at HashPassword's: 3 passes over 64 MiB).
func Argon2idKey(password, salt []byte, passes, memoryKiB uint32, threads uint8, n uint32) []byte {
	return argon2.IDKey(password, salt, passes, memoryKiB, threads, n)
}
