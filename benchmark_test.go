package crypto_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"ella.to/crypto"
)

// Benchmark key operations
func BenchmarkGenerateKey(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, _, err := crypto.GenerateKey()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPrivateKeyEncode(b *testing.B) {
	_, priv, err := crypto.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := priv.Encode()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPublicKeyEncode(b *testing.B) {
	pub, _, err := crypto.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := pub.Encode()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPrivateKeyDecode(b *testing.B) {
	_, priv, err := crypto.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}

	encoded, err := priv.Encode()
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		priv2 := &crypto.PrivateKey{}
		err := priv2.Decode(encoded)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPublicKeyDecode(b *testing.B) {
	pub, _, err := crypto.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}

	encoded, err := pub.Encode()
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pub2 := &crypto.PublicKey{}
		err := pub2.Decode(encoded)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncapsulate(b *testing.B) {
	pub, _, err := crypto.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := pub.Encapsulate(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecapsulate(b *testing.B) {
	pub, priv, err := crypto.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	_, enc, err := pub.Encapsulate()
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := priv.Decapsulate(enc); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign(b *testing.B) {
	_, priv, err := crypto.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}

	data := []byte("benchmark data for signing")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = priv.Sign(data)
	}
}

func BenchmarkVerify(b *testing.B) {
	pub, priv, err := crypto.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}

	data := []byte("benchmark data for signing")
	signature := priv.Sign(data)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pub.Verify(signature)
	}
}

// Benchmark encryption operations
func BenchmarkEncrypt(b *testing.B) {
	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	if err != nil {
		b.Fatal(err)
	}

	data := make([]byte, 1024)
	_, err = io.ReadFull(rand.Reader, data)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := crypto.Encrypt(key, data)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecrypt(b *testing.B) {
	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	if err != nil {
		b.Fatal(err)
	}

	data := make([]byte, 1024)
	_, err = io.ReadFull(rand.Reader, data)
	if err != nil {
		b.Fatal(err)
	}

	ciphertext, err := crypto.Encrypt(key, data)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := crypto.Decrypt(key, ciphertext)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptSmall(b *testing.B) {
	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	if err != nil {
		b.Fatal(err)
	}

	data := []byte("hello world")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := crypto.Encrypt(key, data)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptLarge(b *testing.B) {
	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	if err != nil {
		b.Fatal(err)
	}

	data := make([]byte, 1024*1024) // 1MB
	_, err = io.ReadFull(rand.Reader, data)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := crypto.Encrypt(key, data)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptStream(b *testing.B) {
	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	if err != nil {
		b.Fatal(err)
	}

	data := make([]byte, 10*1024) // 10KB
	_, err = io.ReadFull(rand.Reader, data)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reader := bytes.NewReader(data)
		var output bytes.Buffer
		_, err := crypto.EncryptStream(key, 1024, &output, reader)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecryptStream(b *testing.B) {
	var key [32]byte
	_, err := io.ReadFull(rand.Reader, key[:])
	if err != nil {
		b.Fatal(err)
	}

	data := make([]byte, 10*1024) // 10KB
	_, err = io.ReadFull(rand.Reader, data)
	if err != nil {
		b.Fatal(err)
	}

	reader := bytes.NewReader(data)
	var encrypted bytes.Buffer
	_, err = crypto.EncryptStream(key, 1024, &encrypted, reader)
	if err != nil {
		b.Fatal(err)
	}

	encryptedData := encrypted.Bytes()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reader := bytes.NewReader(encryptedData)
		var output bytes.Buffer
		_, err := crypto.DecryptStream(key, 1024, &output, reader)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// Benchmark password operations
func BenchmarkHashPassword(b *testing.B) {
	password := "testpassword123"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := crypto.HashPassword(password, crypto.WithCost(3))
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHashPasswordWithSalt(b *testing.B) {
	password := "testpassword123"
	salt := "testsalt"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := crypto.HashPassword(password, crypto.WithSalt(salt), crypto.WithCost(3))
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHashPasswordWithPepper(b *testing.B) {
	password := "testpassword123"
	pepper := "testpepper"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := crypto.HashPassword(password, crypto.WithPepper(pepper), crypto.WithCost(3))
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHashPasswordAll(b *testing.B) {
	password := "testpassword123"
	salt := "testsalt"
	pepper := "testpepper"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := crypto.HashPassword(password, crypto.WithSalt(salt), crypto.WithPepper(pepper), crypto.WithCost(3))
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheckPasswordHash(b *testing.B) {
	password := "testpassword123"
	hash, err := crypto.HashPassword(password, crypto.WithCost(3))
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = crypto.CheckPasswordHash(hash, password, crypto.WithCost(3))
	}
}

func BenchmarkParsePublicKey(b *testing.B) {
	pub, _, err := crypto.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}

	pubStr := pub.String()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := crypto.ParsePublicKey(pubStr)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParsePrivateKey(b *testing.B) {
	_, priv, err := crypto.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}

	privStr := priv.String()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := crypto.ParsePrivateKey(privStr)
		if err != nil {
			b.Fatal(err)
		}
	}
}
