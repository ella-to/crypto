package crypto_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"ella.to/crypto"
)

func TestSign(t *testing.T) {
	t.Parallel()

	pub, priv, err := crypto.GenerateKey()
	assert.NoError(t, err)

	data := []byte("hello world")

	signature := priv.Sign(data)

	assert.True(t, pub.Verify(signature))
	assert.Equal(t, len(data)+crypto.SignOverhead, len(signature))
	assert.Equal(t, data, []byte(signature[crypto.SignOverhead:]))
}

func TestGenerateKey(t *testing.T) {
	t.Parallel()

	pub, priv, err := crypto.GenerateKey()
	require.NoError(t, err)
	require.NotNil(t, pub)
	require.NotNil(t, priv)

	// Test that generated keys are different each time
	pub2, priv2, err := crypto.GenerateKey()
	require.NoError(t, err)
	assert.NotEqual(t, pub.String(), pub2.String())
	assert.NotEqual(t, priv.String(), priv2.String())
}

func TestPrivateKeyEncodeDecode(t *testing.T) {
	t.Parallel()

	_, priv, err := crypto.GenerateKey()
	require.NoError(t, err)

	// Test encoding
	encoded, err := priv.Encode()
	require.NoError(t, err)
	assert.Equal(t, crypto.PrivateKeySize, len(encoded))

	// Test decoding
	priv2 := &crypto.PrivateKey{}
	err = priv2.Decode(encoded)
	require.NoError(t, err)

	// Verify they're the same
	encoded2, err := priv2.Encode()
	require.NoError(t, err)
	assert.Equal(t, encoded, encoded2)
}

func TestPublicKeyEncodeDecode(t *testing.T) {
	t.Parallel()

	pub, _, err := crypto.GenerateKey()
	require.NoError(t, err)

	// Test encoding
	encoded, err := pub.Encode()
	require.NoError(t, err)
	assert.Equal(t, crypto.PublicKeySize, len(encoded))

	// Test decoding
	pub2 := &crypto.PublicKey{}
	err = pub2.Decode(encoded)
	require.NoError(t, err)

	// Verify they're the same
	encoded2, err := pub2.Encode()
	require.NoError(t, err)
	assert.Equal(t, encoded, encoded2)
}

func TestPrivateKeyStringMarshal(t *testing.T) {
	t.Parallel()

	_, priv, err := crypto.GenerateKey()
	require.NoError(t, err)

	// Test String() method
	str := priv.String()
	assert.Equal(t, crypto.PrivateKeySize*2, len(str)) // hex encoding doubles length

	// Test MarshalText
	marshaled, err := priv.MarshalText()
	require.NoError(t, err)
	assert.Equal(t, str, string(marshaled))

	// Test UnmarshalText
	priv2 := &crypto.PrivateKey{}
	err = priv2.UnmarshalText(marshaled)
	require.NoError(t, err)
	assert.Equal(t, priv.String(), priv2.String())
}

func TestPublicKeyStringMarshal(t *testing.T) {
	t.Parallel()

	pub, _, err := crypto.GenerateKey()
	require.NoError(t, err)

	// Test String() method
	str := pub.String()
	assert.Equal(t, crypto.PublicKeySize*2, len(str)) // hex encoding doubles length

	// Test MarshalText
	marshaled, err := pub.MarshalText()
	require.NoError(t, err)
	assert.Equal(t, str, string(marshaled))

	// Test UnmarshalText
	pub2 := &crypto.PublicKey{}
	err = pub2.UnmarshalText(marshaled)
	require.NoError(t, err)
	assert.Equal(t, pub.String(), pub2.String())
}

func TestSharedKey(t *testing.T) {
	t.Parallel()

	pub1, priv1, err := crypto.GenerateKey()
	require.NoError(t, err)

	pub2, priv2, err := crypto.GenerateKey()
	require.NoError(t, err)

	shared1 := priv1.SharedKey(pub2)
	shared2 := priv2.SharedKey(pub1)

	assert.Equal(t, shared1, shared2)
	assert.Equal(t, 32, len(shared1))
}

func TestPublicKeyHash(t *testing.T) {
	t.Parallel()

	pub, _, err := crypto.GenerateKey()
	require.NoError(t, err)

	hash1, err := pub.Hash()
	require.NoError(t, err)

	hash2, err := pub.Hash()
	require.NoError(t, err)

	// Hash should be deterministic
	assert.Equal(t, hash1, hash2)

	// Different keys should have different hashes
	pub3, _, err := crypto.GenerateKey()
	require.NoError(t, err)
	hash3, err := pub3.Hash()
	require.NoError(t, err)
	assert.NotEqual(t, hash1, hash3)
}

func TestParseKeys(t *testing.T) {
	t.Parallel()

	pub, priv, err := crypto.GenerateKey()
	require.NoError(t, err)

	// Test ParsePublicKey
	pubParsed, err := crypto.ParsePublicKey(pub.String())
	require.NoError(t, err)
	assert.Equal(t, pub.String(), pubParsed.String())

	// Test ParsePrivateKey
	privParsed, err := crypto.ParsePrivateKey(priv.String())
	require.NoError(t, err)
	assert.Equal(t, priv.String(), privParsed.String())
}

func TestSignedStringMarshal(t *testing.T) {
	t.Parallel()

	_, priv, err := crypto.GenerateKey()
	require.NoError(t, err)

	data := []byte("test data")
	signature := priv.Sign(data)

	// Test String() method
	str := signature.String()
	assert.Equal(t, len(signature)*2, len(str)) // hex encoding doubles length

	// Test MarshalText
	marshaled, err := signature.MarshalText()
	require.NoError(t, err)
	assert.Equal(t, str, string(marshaled))

	// Test UnmarshalText
	var signature2 crypto.Signed
	err = signature2.UnmarshalText(marshaled)
	require.NoError(t, err)
	assert.Equal(t, signature, signature2)
}

func TestKeyErrorCases(t *testing.T) {
	t.Parallel()

	t.Run("PrivateKey wrong size decode", func(t *testing.T) {
		priv := &crypto.PrivateKey{}
		err := priv.Decode([]byte("too short"))
		assert.Equal(t, crypto.ErrWrongFormat, err)
	})

	t.Run("PublicKey wrong size decode", func(t *testing.T) {
		pub := &crypto.PublicKey{}
		err := pub.Decode([]byte("too short"))
		assert.Equal(t, crypto.ErrWrongFormat, err)
	})

	t.Run("PrivateKey invalid hex", func(t *testing.T) {
		priv := &crypto.PrivateKey{}
		err := priv.UnmarshalText([]byte("invalid hex"))
		assert.Error(t, err)
	})

	t.Run("PublicKey invalid hex", func(t *testing.T) {
		pub := &crypto.PublicKey{}
		err := pub.UnmarshalText([]byte("invalid hex"))
		assert.Error(t, err)
	})

	t.Run("Signed invalid hex", func(t *testing.T) {
		var signed crypto.Signed
		err := signed.UnmarshalText([]byte("invalid hex"))
		assert.Error(t, err)
	})

	t.Run("ParsePublicKey invalid hex", func(t *testing.T) {
		_, err := crypto.ParsePublicKey("invalid hex")
		assert.Error(t, err)
	})

	t.Run("ParsePrivateKey invalid hex", func(t *testing.T) {
		_, err := crypto.ParsePrivateKey("invalid hex")
		assert.Error(t, err)
	})

	t.Run("ParsePublicKey wrong size", func(t *testing.T) {
		_, err := crypto.ParsePublicKey("deadbeef")
		assert.Equal(t, crypto.ErrWrongFormat, err)
	})

	t.Run("ParsePrivateKey wrong size", func(t *testing.T) {
		_, err := crypto.ParsePrivateKey("deadbeef")
		assert.Equal(t, crypto.ErrWrongFormat, err)
	})
}

func TestSignVerifyInvalidSignature(t *testing.T) {
	t.Parallel()

	pub, priv, err := crypto.GenerateKey()
	require.NoError(t, err)

	data := []byte("hello world")
	signature := priv.Sign(data)

	// Valid signature should verify
	assert.True(t, pub.Verify(signature))

	// Invalid signature should not verify
	invalidSig := make([]byte, len(signature))
	copy(invalidSig, signature)
	invalidSig[0] ^= 0xFF // flip some bits
	assert.False(t, pub.Verify(invalidSig))

	// Wrong public key should not verify
	pub2, _, err := crypto.GenerateKey()
	require.NoError(t, err)
	assert.False(t, pub2.Verify(signature))

	// Empty signature should not verify
	assert.False(t, pub.Verify([]byte{}))

	// Short signature should not verify
	assert.False(t, pub.Verify(signature[:10]))
}
