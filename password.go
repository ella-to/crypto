package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2id's cost (RFC 9106's second recommended setting): 64 MiB and 3
// passes per hash, so each guess costs an attacker as much.
const (
	argonMemoryKiB = 64 * 1024
	argonPasses    = 3
	argonThreads   = 4
	argonSaltSize  = 16
	argonKeySize   = 32
)

type password struct {
	pepper string
	salt   string
	cost   int
}

func (p *password) getValue(pass string) []byte {
	result := make([]byte, 0, len(p.salt)+len(pass)+len(p.pepper))
	result = append(result, p.salt...)
	result = append(result, pass...)
	result = append(result, p.pepper...)
	return result
}

type passwordOpt interface {
	configurePassword(*password)
}

type passwordOptionFunc func(*password)

func (f passwordOptionFunc) configurePassword(p *password) {
	f(p)
}

// WithPepper adds an application secret after the password.
func WithPepper(pepper string) passwordOpt {
	return passwordOptionFunc(func(p *password) {
		p.pepper = pepper
	})
}

// WithCost sets Argon2id's passes; below 3, it stays 3. A hash keeps its
// own cost, so CheckPasswordHash ignores it.
func WithCost(cost int) passwordOpt {
	return passwordOptionFunc(func(p *password) {
		p.cost = cost
	})
}

// WithSalt adds a value of yours before the password (each hash also has
// its own random salt).
func WithSalt(salt string) passwordOpt {
	return passwordOptionFunc(func(p *password) {
		p.salt = salt
	})
}

// HashPassword hashes a password with Argon2id (64 MiB, 3 passes, a random
// 16-byte salt), in the standard encoding:
//
//	$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
func HashPassword(value string, opts ...passwordOpt) (string, error) {
	p := &password{cost: argonPasses}
	for _, opt := range opts {
		opt.configurePassword(p)
	}
	passes := uint32(max(p.cost, argonPasses))

	salt := make([]byte, argonSaltSize)
	rand.Read(salt)
	key := argon2.IDKey(p.getValue(value), salt, passes, argonMemoryKiB, argonThreads, argonKeySize)
	b64 := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemoryKiB, passes, argonThreads, b64(salt), b64(key)), nil
}

// CheckPasswordHash reports whether pass is the password hash was made
// from, with the same salt and pepper options.
func CheckPasswordHash(hash string, pass string, opts ...passwordOpt) bool {
	p := &password{}
	for _, opt := range opts {
		opt.configurePassword(p)
	}

	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false
	}
	var memory, passes uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &passes, &threads); err != nil {
		return false
	}
	// a stored hash can't ask for more than 4 GiB or 100 passes per check
	if memory == 0 || memory > 4<<20 || passes == 0 || passes > 100 || threads == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey(p.getValue(pass), salt, passes, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}
