package crypto_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"ella.to/crypto"
)

func TestGenerateKey(t *testing.T) {
	pub, priv, err := crypto.GenerateKey()
	require.NoError(t, err)
	require.True(t, pub.Equal(priv.PublicKey()))

	pub2, _, err := crypto.GenerateKey()
	require.NoError(t, err)
	require.False(t, pub.Equal(pub2))
}

func TestSign(t *testing.T) {
	pub, priv, err := crypto.GenerateKey()
	require.NoError(t, err)
	other, _, err := crypto.GenerateKey()
	require.NoError(t, err)

	data := []byte("important data")
	signed := priv.Sign(data)
	require.Len(t, signed, crypto.SignatureSize+len(data))
	require.Equal(t, data, signed.Data())
	require.True(t, pub.Verify(signed))
	require.False(t, other.Verify(signed), "another key's signature")

	changed := append(crypto.Signed{}, signed...)
	changed[len(changed)-1] ^= 1
	require.False(t, pub.Verify(changed), "a changed message")
	changed = append(crypto.Signed{}, signed...)
	changed[0] ^= 1
	require.False(t, pub.Verify(changed), "a changed signature")
	require.False(t, pub.Verify(signed[:10]), "too short")
	require.Nil(t, crypto.Signed("short").Data())

	sig := priv.SignDetached(data)
	require.Len(t, sig, crypto.SignatureSize)
	require.True(t, pub.VerifyDetached(data, sig))
	require.False(t, pub.VerifyDetached([]byte("other data"), sig))

	// hedged signing: two signatures of the same data differ, both verify
	require.NotEqual(t, sig, priv.SignDetached(data))
}

func TestPublicKeyEncryption(t *testing.T) {
	pub, priv, err := crypto.GenerateKey()
	require.NoError(t, err)
	_, other, err := crypto.GenerateKey()
	require.NoError(t, err)

	for _, size := range []int{0, 1, 1000, 1 << 20} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i)
		}
		sealed, err := pub.Encrypt(data, []byte("aad"))
		require.NoError(t, err)
		require.Len(t, sealed, size+crypto.PublicEncryptionOverhead)

		got, err := priv.Decrypt(sealed, []byte("aad"))
		require.NoError(t, err)
		require.Equal(t, data, append([]byte{}, got...))

		_, err = priv.Decrypt(sealed, []byte("other aad"))
		require.ErrorIs(t, err, crypto.ErrDecryptMsg)
		_, err = other.Decrypt(sealed, []byte("aad"))
		require.ErrorIs(t, err, crypto.ErrDecryptMsg)
	}

	sealed, err := pub.Encrypt([]byte("hello"), nil)
	require.NoError(t, err)
	sealed[len(sealed)-1] ^= 1
	_, err = priv.Decrypt(sealed, nil)
	require.ErrorIs(t, err, crypto.ErrDecryptMsg)
	_, err = priv.Decrypt(sealed[:100], nil)
	require.ErrorIs(t, err, crypto.ErrDecryptMsg)

	// a fresh encapsulation every time: the same message never looks the same
	a, _ := pub.Encrypt([]byte("same"), nil)
	b, _ := pub.Encrypt([]byte("same"), nil)
	require.NotEqual(t, a, b)
}

func TestSharedKey(t *testing.T) {
	pub, priv, err := crypto.GenerateKey()
	require.NoError(t, err)
	_, other, err := crypto.GenerateKey()
	require.NoError(t, err)

	shared, enc, err := pub.Encapsulate()
	require.NoError(t, err)
	require.Len(t, enc, crypto.EncapsulationSize)

	got, err := priv.Decapsulate(enc)
	require.NoError(t, err)
	require.Equal(t, shared, got)

	wrong, err := other.Decapsulate(enc)
	require.NoError(t, err, "ML-KEM rejects implicitly: a wrong key gives a wrong, random key")
	require.NotEqual(t, shared, wrong)

	_, err = priv.Decapsulate(enc[:10])
	require.ErrorIs(t, err, crypto.ErrWrongFormat)

	// the shared key encrypts like any other
	ct, err := crypto.Encrypt(shared, []byte("secret message"))
	require.NoError(t, err)
	pt, err := crypto.Decrypt(got, ct)
	require.NoError(t, err)
	require.Equal(t, "secret message", string(pt))

	again, enc2, err := pub.Encapsulate()
	require.NoError(t, err)
	require.NotEqual(t, shared, again)
	require.NotEqual(t, enc, enc2)
}

func TestKeyEncoding(t *testing.T) {
	pub, priv, err := crypto.GenerateKey()
	require.NoError(t, err)

	pb, err := pub.Encode()
	require.NoError(t, err)
	require.Len(t, pb, crypto.PublicKeySize)
	kb, err := priv.Encode()
	require.NoError(t, err)
	require.Len(t, kb, crypto.PrivateKeySize)

	var pub2 crypto.PublicKey
	require.NoError(t, pub2.Decode(pb))
	require.True(t, pub.Equal(&pub2))
	var priv2 crypto.PrivateKey
	require.NoError(t, priv2.Decode(kb))
	require.True(t, pub.Equal(priv2.PublicKey()))

	// what one decoded key does, the other undoes
	sealed, err := pub2.Encrypt([]byte("x"), nil)
	require.NoError(t, err)
	_, err = priv2.Decrypt(sealed, nil)
	require.NoError(t, err)
	require.True(t, pub.Verify(priv2.Sign([]byte("y"))))

	// strings and JSON
	pub3, err := crypto.ParsePublicKey(pub.String())
	require.NoError(t, err)
	require.True(t, pub.Equal(pub3))
	priv3, err := crypto.ParsePrivateKey(priv.String())
	require.NoError(t, err)
	require.Equal(t, priv.String(), priv3.String())

	type pair struct {
		Pub    *crypto.PublicKey  `json:"pub"`
		Priv   *crypto.PrivateKey `json:"priv"`
		Signed crypto.Signed      `json:"signed"`
	}
	raw, err := json.Marshal(pair{pub, priv, priv.Sign([]byte("z"))})
	require.NoError(t, err)
	var back pair
	require.NoError(t, json.Unmarshal(raw, &back))
	require.True(t, pub.Equal(back.Pub))
	require.Equal(t, priv.String(), back.Priv.String())
	require.True(t, back.Pub.Verify(back.Signed))

	h1, err := pub.Hash()
	require.NoError(t, err)
	h2, err := pub3.Hash()
	require.NoError(t, err)
	require.Equal(t, h1, h2)
}

func TestKeyDecodeErrors(t *testing.T) {
	pub, priv, err := crypto.GenerateKey()
	require.NoError(t, err)
	pb, _ := pub.Encode()
	kb, _ := priv.Encode()

	var p crypto.PublicKey
	var k crypto.PrivateKey
	require.ErrorIs(t, p.Decode(pb[:100]), crypto.ErrWrongFormat)
	require.ErrorIs(t, k.Decode(kb[:10]), crypto.ErrWrongFormat)

	// another version byte: a key from another suite
	pb[0], kb[0] = 9, 9
	require.ErrorIs(t, p.Decode(pb), crypto.ErrWrongFormat)
	require.ErrorIs(t, k.Decode(kb), crypto.ErrWrongFormat)

	// v0.0.x keys (64 and 96 bytes) are refused, not misread
	require.ErrorIs(t, p.Decode(make([]byte, 64)), crypto.ErrWrongFormat)
	require.ErrorIs(t, k.Decode(make([]byte, 96)), crypto.ErrWrongFormat)

	_, err = crypto.ParsePublicKey("not hex")
	require.Error(t, err)
	_, err = crypto.ParsePrivateKey("abcd")
	require.ErrorIs(t, err, crypto.ErrWrongFormat)
}

// Key derivation: HKDF-SHA-512, a key per purpose from one root.
func TestDeriveKey(t *testing.T) {
	var root [32]byte
	root[0] = 1
	a, b := crypto.DeriveKey(root, "files"), crypto.DeriveKey(root, "names")
	require.NotEqual(t, a, b)
	require.Equal(t, a, crypto.DeriveKey(root, "files"))
	root[0] = 2
	require.NotEqual(t, a, crypto.DeriveKey(root, "files"))
}
