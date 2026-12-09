package crypto

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

func seed(n int, b byte) []byte { return bytes.Repeat([]byte{b}, n) }

// The building blocks give exactly what the standard library gives: a
// program keeping its own format gets the same bytes through them.
func TestSigningKey(t *testing.T) {
	k, err := NewSigningKey(seed(SigningSeedSize, 7))
	if err != nil {
		t.Fatal(err)
	}
	std, _ := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed(SigningSeedSize, 7))
	if !bytes.Equal(k.PublicKey(), std.PublicKey().Bytes()) || len(k.PublicKey()) != SigningPublicKeySize {
		t.Fatal("not the standard library's key for the seed")
	}

	sig, err := k.SignContext([]byte("data"), "login")
	if err != nil {
		t.Fatal(err)
	}
	if mldsa.Verify(std.PublicKey(), []byte("data"), sig, &mldsa.Options{Context: "login"}) != nil {
		t.Fatal("the standard library doesn't verify it")
	}
	if err := VerifyContext(k.PublicKey(), []byte("data"), sig, "login"); err != nil {
		t.Fatal(err)
	}
	stdSig, _ := std.Sign(nil, []byte("data"), &mldsa.Options{Context: "login"})
	if err := VerifyContext(k.PublicKey(), []byte("data"), stdSig, "login"); err != nil {
		t.Fatal("the standard library's signature:", err)
	}
	for _, c := range []struct {
		data, ctx string
	}{{"data", "write"}, {"data", ""}, {"other", "login"}} {
		if err := VerifyContext(k.PublicKey(), []byte(c.data), sig, c.ctx); !errors.Is(err, ErrSignature) {
			t.Errorf("%q for %q verified: %v", c.data, c.ctx, err)
		}
	}
	if err := VerifyContext([]byte("short"), []byte("data"), sig, "login"); !errors.Is(err, ErrWrongFormat) {
		t.Errorf("a bad key: %v", err)
	}
	if _, err := k.SignContext(nil, strings.Repeat("x", MaxContext+1)); !errors.Is(err, ErrWrongFormat) {
		t.Errorf("a context too long: %v", err)
	}
	if _, err := NewSigningKey(seed(31, 1)); !errors.Is(err, ErrWrongFormat) {
		t.Errorf("a short seed: %v", err)
	}
	if CheckSigningPublicKey(k.PublicKey()) != nil || CheckSigningPublicKey([]byte("x")) == nil {
		t.Error("CheckSigningPublicKey")
	}
}

func TestDecapsulationKey(t *testing.T) {
	k, err := NewDecapsulationKey(seed(DecapsulationSeedSize, 9))
	if err != nil {
		t.Fatal(err)
	}
	std, _ := mlkem.NewDecapsulationKey1024(seed(DecapsulationSeedSize, 9))
	if !bytes.Equal(k.EncapsulationKey(), std.EncapsulationKey().Bytes()) || len(k.EncapsulationKey()) != EncapsulationKeySize {
		t.Fatal("not the standard library's key for the seed")
	}
	secret, ct, err := EncapsulateSecret(k.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := std.Decapsulate(ct); !bytes.Equal(got, secret) {
		t.Fatal("the standard library gets another secret")
	}
	if got, err := k.DecapsulateSecret(ct); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("DecapsulateSecret: %v", err)
	}
	stdSecret, stdCT := std.EncapsulationKey().Encapsulate()
	if got, _ := k.DecapsulateSecret(stdCT); !bytes.Equal(got, stdSecret) {
		t.Fatal("the standard library's ciphertext")
	}
	if _, _, err := EncapsulateSecret([]byte("x")); !errors.Is(err, ErrWrongFormat) {
		t.Errorf("a bad key: %v", err)
	}
	if _, err := k.DecapsulateSecret([]byte("x")); !errors.Is(err, ErrWrongFormat) {
		t.Errorf("a bad ciphertext: %v", err)
	}
	if _, err := NewDecapsulationKey(seed(32, 1)); !errors.Is(err, ErrWrongFormat) {
		t.Errorf("a short seed: %v", err)
	}
	if CheckEncapsulationKey(k.EncapsulationKey()) != nil || CheckEncapsulationKey([]byte("x")) == nil {
		t.Error("CheckEncapsulationKey")
	}
}

func TestHKDFMACArgon2id(t *testing.T) {
	secret := make([]byte, 32)
	rand.Read(secret)
	got, err := HKDF(secret, []byte("salt"), "info", 64)
	want, _ := hkdf.Key(sha512.New, secret, []byte("salt"), "info", 64)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("HKDF")
	}
	if k := DeriveKey([32]byte(secret), "purpose"); !bytes.Equal(must(HKDF(secret, nil, "purpose", 32)), k[:]) {
		t.Fatal("HKDF without a salt is DeriveKey")
	}

	m := hmac.New(sha512.New, secret)
	m.Write([]byte("kind\x00name"))
	if !bytes.Equal(MAC(secret, []byte("kind"), []byte{0}, []byte("name")), m.Sum(nil)) {
		t.Fatal("MAC")
	}

	salt := seed(16, 3)
	if !bytes.Equal(Argon2idKey([]byte("pw"), salt, 1, 64, 1, 64), argon2.IDKey([]byte("pw"), salt, 1, 64, 1, 64)) {
		t.Fatal("Argon2idKey")
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
