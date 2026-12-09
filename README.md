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

**crypto** is post-quantum encryption, signatures and password hashing for Go, on the standard library.

</div>

## Post-quantum, from v0.1.0

Data encrypted today can be stored now and decrypted later, once quantum
computers break the elliptic curves it relied on ("harvest now, decrypt
later"). From **v0.1.0**, ella.to/crypto uses only algorithms that resist
them, at the strongest level each standard defines (NIST category 5, as
CNSA 2.0 requires), all from Go's standard library but Argon2id:

| | Algorithm | |
| --- | --- | --- |
| **Sharing** | ML-KEM-1024 (FIPS 203) | a fresh key per message, for the holder of one private key only |
| **Signatures** | ML-DSA-87 (FIPS 204) | |
| **Encryption** | AES-256-GCM | authenticated; a random nonce per write |
| **Key derivation** | HKDF-SHA-512 | every key from one random 256-bit root |
| **Naming** | HMAC-SHA-512 | a keyed hash: names that reveal nothing |
| **Padding** | 2ⁿ bytes, ≥ 512 | a PIN and a paragraph look the same |
| **Passwords** | Argon2id | 64 MiB, 3 passes, a random salt per hash |

v0.0.x (Curve25519, Ed25519, NaCl, bcrypt) is not compatible: its keys,
ciphertexts and password hashes don't open with v0.1.0. To move data,
decrypt it with v0.0.5 and encrypt it again with v0.1.0; to move users,
re-hash each password at their next login. See [Changes](#changes-from-v00x).

## Installation

```bash
go get ella.to/crypto@v0.1.0
```

Go 1.27 or later (`crypto/mlkem`, `crypto/mldsa`).

## Keys

```go
pub, priv, err := crypto.GenerateKey()
```

A private key is one random 256-bit root; its ML-KEM-1024 and ML-DSA-87
keys are derived from it with HKDF-SHA-512. Keys encode to bytes and hex,
and marshal as text (JSON):

```go
pub, err := crypto.ParsePublicKey(pub.String())   // 4161 bytes, as hex
priv, err := crypto.ParsePrivateKey(priv.String()) // 33 bytes, as hex
h, err := pub.Hash()                               // SHA-256 of the public key
```

Pin a person's public key the first time you see it (`pub.Hash()`), and
refuse a different one after.

## Sharing

Encrypt for one person: a fresh ML-KEM-1024 key per message, which only
their private key recovers. `aad` (may be nil) is authenticated, not
encrypted.

```go
sealed, err := pub.Encrypt(data, aad)
data, err := priv.Decrypt(sealed, aad)
```

Or share a 256-bit key, to encrypt much with:

```go
key, encapsulation, err := pub.Encapsulate() // send them encapsulation
key, err := priv.Decapsulate(encapsulation)  // they get the same key
```

## Encryption

AES-256-GCM, a random nonce per message:

```go
sealed, err := crypto.Encrypt(key, data)       // key is [32]byte
data, err := crypto.Decrypt(key, sealed)

sealed, err := crypto.Seal(&key, data, aad)    // with additional data
data, err := crypto.Open(&key, sealed, aad)

dst, err = crypto.EncryptAppend(dst, &key, data) // no allocation when dst has room
dst, err = crypto.DecryptAppend(dst, &key, sealed)
```

`crypto.EncryptionOverhead` (28 bytes) is what a message gains.

### Streams

For data too big for memory, in blocks:

```go
n, err := crypto.EncryptStream(key, 64*1024, w, r)
n, err := crypto.DecryptStream(key, 64*1024, w, r) // the same block size
```

Each stream gets its own key (HKDF-SHA-512 from the key and a random
salt), and each block authenticates its number and whether it is the last:
blocks can't be reordered, dropped or moved between streams, and a stream
cut short is refused. A stream adds `crypto.StreamHeaderSize` (32 bytes),
and each block `crypto.StreamOverhead` (28).

## Key derivation, naming, padding

```go
filesKey := crypto.DeriveKey(root, "files")          // HKDF-SHA-512: a key per purpose
name := crypto.Name(namesKey, space, path)           // HMAC-SHA-512, hex: a row's name

sealed, err := crypto.Encrypt(key, crypto.Pad(pin))  // padded to 512, 1024, 2048... bytes
padded, err := crypto.Decrypt(key, sealed)
pin, err := crypto.Unpad(padded)
```

## Signatures

ML-DSA-87, hedged (randomized):

```go
signed := priv.Sign(data)           // signature, then data
ok := pub.Verify(signed)
data := signed.Data()

sig := priv.SignDetached(data)      // 4627 bytes
ok := pub.VerifyDetached(data, sig)
```

For a login, have the server send a random challenge, sign it, and let
the server verify the signature: it never sees a password.

## Passwords

Argon2id: 64 MiB, 3 passes, a random 16-byte salt per hash, in the
standard `$argon2id$v=19$m=65536,t=3,p=4$…` encoding:

```go
hashed, err := crypto.HashPassword("my-password")
ok := crypto.CheckPasswordHash(hashed, "my-password")

// your own salt and an application pepper, given again to check
hashed, err := crypto.HashPassword("my-password", crypto.WithSalt(userID), crypto.WithPepper(pepper))
ok := crypto.CheckPasswordHash(hashed, "my-password", crypto.WithSalt(userID), crypto.WithPepper(pepper))

hashed, err := crypto.HashPassword("my-password", crypto.WithCost(4)) // more passes; never fewer than 3
```

## Building blocks

What `PrivateKey` and `PublicKey` are made of, for a program with its own
key schedule and wire format, which must stay what it is byte for byte
(v0.1.1). Start fresh with the API above instead: it makes these choices
for you.

```go
sk, err := crypto.NewSigningKey(seed)                      // ML-DSA-87 from a 32-byte seed
sig, err := sk.SignContext(data, "login")                  // an ML-DSA context: a purpose
err = crypto.VerifyContext(sk.PublicKey(), data, sig, "login") // fails for any other context

dk, err := crypto.NewDecapsulationKey(seed)                // ML-KEM-1024 from a 64-byte seed
secret, ct, err := crypto.EncapsulateSecret(dk.EncapsulationKey())
secret, err = dk.DecapsulateSecret(ct)                     // ML-KEM's own shared secret, underived

key, err := crypto.HKDF(secret, salt, "purpose", 32)       // HKDF-SHA-512, with a salt
mac := crypto.MAC(key, part1, part2)                       // HMAC-SHA-512 of the parts, as they are
k := crypto.Argon2idKey(password, salt, 3, 64*1024, 4, 32) // Argon2id's raw key, your cost
```

`CheckSigningPublicKey` and `CheckEncapsulationKey` reject bytes that
aren't keys. Each gives exactly what Go's `crypto/mldsa`, `crypto/mlkem`,
`crypto/hkdf`, `crypto/hmac` and `x/crypto/argon2` give.

## Changes from v0.0.x

| v0.0.x | v0.1.0 |
| --- | --- |
| Curve25519 key exchange | ML-KEM-1024 |
| Ed25519 signatures | ML-DSA-87 |
| NaCl secretbox (XSalsa20-Poly1305) | AES-256-GCM |
| bcrypt | Argon2id |
| `priv.SharedKey(pub)` | `pub.Encapsulate()` and `priv.Decapsulate(encapsulation)`: a KEM shares a key one way, so the sender makes it and sends the encapsulation |
| `EncryptionOverhead` 40 | 28 |
| stream blocks sealed alone | a stream header, and blocks bound to their number and position |

Every other function keeps its name and signature. New: `pub.Encrypt`,
`priv.Decrypt`, `Seal`, `Open`, `DeriveKey`, `KeyedHash`, `Name`, `Pad`,
`Unpad`, `SignDetached`, `VerifyDetached`, `Signed.Data`.

## License

MIT — see [LICENSE](LICENSE) for details.
