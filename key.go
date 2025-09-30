package crypto

import (
	"crypto/rand"
	"encoding/hex"
	"errors"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/sign"

	"ella.to/hash"
)

var ErrWrongFormat = errors.New("wrong format")

const (
	PublicKeySize  = 32 + 32
	PrivateKeySize = 32 + 64
	SignOverhead   = sign.Overhead
)

type Signed []byte

func (s Signed) String() string {
	return hex.EncodeToString(s)
}

func (s *Signed) UnmarshalText(text []byte) error {
	rr, err := hex.DecodeString(string(text))
	if err != nil {
		return err
	}

	*s = rr
	return nil
}

func (h Signed) MarshalText() ([]byte, error) {
	return []byte(h.String()), nil
}

type PrivateKey struct {
	encryptionKey [32]byte
	signingKey    [64]byte
}

func (p *PrivateKey) SharedKey(pub *PublicKey) [32]byte {
	var sharedKey [32]byte
	box.Precompute(&sharedKey, &pub.decryptionKey, &p.encryptionKey)
	return sharedKey
}

func (p *PrivateKey) Sign(data []byte) Signed {
	return sign.Sign(nil, data, &p.signingKey)
}

func (p *PrivateKey) Encode() ([]byte, error) {
	result := make([]byte, PrivateKeySize)
	copy(result[:32], p.encryptionKey[:])
	copy(result[32:], p.signingKey[:])
	return result, nil
}

func (p *PrivateKey) Decode(b []byte) error {
	if len(b) != PrivateKeySize {
		return ErrWrongFormat
	}

	copy(p.encryptionKey[:], b[:32])
	copy(p.signingKey[:], b[32:])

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

func (p *PrivateKey) MarshalText() ([]byte, error) {
	return []byte(p.String()), nil
}

type PublicKey struct {
	decryptionKey   [32]byte
	verificationKey [32]byte
}

func (p *PublicKey) Hash() (hashed hash.Hash, err error) {
	data, err := p.Encode()
	if err != nil {
		return
	}

	return hash.FromBytes(data), nil
}

func (p *PublicKey) Verify(data []byte) bool {
	_, ok := sign.Open(nil, data, &p.verificationKey)
	return ok
}

func (p *PublicKey) Encode() ([]byte, error) {
	result := make([]byte, PublicKeySize)
	copy(result[:32], p.decryptionKey[:])
	copy(result[32:], p.verificationKey[:])
	return result, nil
}

func (p *PublicKey) Decode(b []byte) error {
	if len(b) != PublicKeySize {
		return ErrWrongFormat
	}

	copy(p.decryptionKey[:], b[:32])
	copy(p.verificationKey[:], b[32:])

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

func (p *PublicKey) MarshalText() ([]byte, error) {
	return []byte(p.String()), nil
}

func GenerateKey() (*PublicKey, *PrivateKey, error) {
	decruptionKey, encryptionKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	verificationKey, signingKey, err := sign.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	return &PublicKey{
			decryptionKey:   *decruptionKey,
			verificationKey: *verificationKey,
		}, &PrivateKey{
			encryptionKey: *encryptionKey,
			signingKey:    *signingKey,
		}, nil
}

func ParsePublicKey(in string) (*PublicKey, error) {
	data, err := hex.DecodeString(in)
	if err != nil {
		return nil, err
	}

	key := &PublicKey{}
	err = key.Decode(data)
	if err != nil {
		return nil, err
	}

	return key, nil
}

func ParsePrivateKey(in string) (*PrivateKey, error) {
	data, err := hex.DecodeString(in)
	if err != nil {
		return nil, err
	}

	key := &PrivateKey{}
	err = key.Decode(data)
	if err != nil {
		return nil, err
	}

	return key, nil
}
