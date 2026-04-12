```
░█████╗░██████╗░██╗░░░██╗██████╗░████████╗░█████╗░
██╔══██╗██╔══██╗╚██╗░██╔╝██╔══██╗╚══██╔══╝██╔══██╗
██║░░╚═╝██████╔╝░╚████╔╝░██████╔╝░░░██║░░░██║░░██║
██║░░██╗██╔══██╗░░╚██╔╝░░██╔═══╝░░░░██║░░░██║░░██║
╚█████╔╝██║░░██║░░░██║░░░██║░░░░░░░░██║░░░╚█████╔╝
░╚════╝░╚═╝░░╚═╝░░░╚═╝░░░╚═╝░░░░░░░░╚═╝░░░░╚════╝░
```
<div align="center">

[![Go Reference](https://pkg.go.dev/badge/ella.to/crypto.svg)](https://pkg.go.dev/ella.to/crypto)
[![Go Report Card](https://goreportcard.com/badge/ella.to/crypto)](https://goreportcard.com/report/ella.to/crypto)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**crypto** provides key generation, encryption, digital signatures, and password hashing for Go applications.

</div>

## Installation

```bash
go get ella.to/crypto@v0.0.4
```

## Key Pairs

Generate a public/private key pair for encryption and signing. Keys are Curve25519 for key exchange and Ed25519 for signatures.

```go
pub, priv, err := crypto.GenerateKey()
```

### Serialization

Keys can be encoded to bytes, hex strings, and support JSON marshaling out of the box:

```go
// To hex string
fmt.Println(pub.String())  // "a1b2c3..."
fmt.Println(priv.String()) // "d4e5f6..."

// From hex string
pub, err := crypto.ParsePublicKey("a1b2c3...")
priv, err := crypto.ParsePrivateKey("d4e5f6...")

// Binary encode/decode
data, _ := pub.Encode()   // 64 bytes
err = pub.Decode(data)

data, _ = priv.Encode()   // 96 bytes
err = priv.Decode(data)
```

Both key types implement `encoding.TextMarshaler` and `encoding.TextUnmarshaler`, so they work directly with `json.Marshal`/`json.Unmarshal`.

### Hashing a Public Key

```go
h, err := pub.Hash() // returns a hash.Hash (SHA-256 of the public key bytes)
```

## Encryption

### Symmetric Encryption

Encrypt and decrypt data using a shared 32-byte key. Uses NaCl secretbox under the hood — each message gets a random 24-byte nonce prepended to the ciphertext.

```go
var key [32]byte
// ... fill key ...

ciphertext, err := crypto.Encrypt(key, plaintext)
plaintext, err := crypto.Decrypt(key, ciphertext)
```

### Shared Key (ECDH)

Two parties can derive the same shared key from their key pairs. This is the typical pattern for end-to-end encryption:

```go
pubA, privA, _ := crypto.GenerateKey()
pubB, privB, _ := crypto.GenerateKey()

// Both sides derive the same key
sharedA := privA.SharedKey(pubB)
sharedB := privB.SharedKey(pubA)
// sharedA == sharedB

ciphertext, _ := crypto.Encrypt(sharedA, []byte("secret message"))
plaintext, _ := crypto.Decrypt(sharedB, ciphertext)
```

### Streaming Encryption

For large data, use streaming encryption to avoid loading everything into memory. Data is processed in blocks of a configurable size:

```go
// Encrypt from reader to writer
n, err := crypto.EncryptStream(key, 1024, writer, reader)

// Decrypt from reader to writer
n, err := crypto.DecryptStream(key, 1024, writer, reader)
```

The block size must match between encryption and decryption. Each block is independently encrypted, so you get the overhead of a nonce + authentication tag per block.

The overhead per block is defined by `crypto.EncryptionOverhead` (24 bytes nonce + NaCl box overhead).

## Digital Signatures

Sign data with a private key and verify with the corresponding public key:

```go
pub, priv, _ := crypto.GenerateKey()

signed := priv.Sign([]byte("important data"))
fmt.Println(signed.String()) // hex-encoded signature

valid := pub.Verify(signed)  // true
```

The `Signed` type also supports text marshaling for JSON serialization.

## Password Hashing

Hash and verify passwords using bcrypt. Supports optional salt and pepper for additional security:

```go
// Basic usage
hashed, err := crypto.HashPassword("my-password")
ok := crypto.CheckPasswordHash(hashed, "my-password") // true

// With salt and pepper
hashed, err := crypto.HashPassword("my-password",
    crypto.WithSalt("user-specific-salt"),
    crypto.WithPepper("app-secret-pepper"),
)
ok := crypto.CheckPasswordHash(hashed, "my-password",
    crypto.WithSalt("user-specific-salt"),
    crypto.WithPepper("app-secret-pepper"),
)

// Custom bcrypt cost
hashed, err := crypto.HashPassword("my-password",
    crypto.WithCost(12),
)
```

The salt and pepper values are concatenated with the password before hashing (salt + password + pepper), so the same options must be provided for both hashing and verification.

## License

MIT — see [LICENSE](LICENSE) for details.