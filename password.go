package crypto

import (
	"golang.org/x/crypto/bcrypt"
)

type password struct {
	pepper string
	salt   string
	cost   int
}

func (p *password) getValue(pass string) []byte {
	// Pre-calculate total size to avoid reallocations
	totalSize := len(p.salt) + len(pass) + len(p.pepper)
	result := make([]byte, 0, totalSize)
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

func WithPepper(pepper string) passwordOpt {
	return passwordOptionFunc(func(p *password) {
		p.pepper = pepper
	})
}

func WithCost(cost int) passwordOpt {
	return passwordOptionFunc(func(p *password) {
		p.cost = cost
	})
}

func WithSalt(salt string) passwordOpt {
	return passwordOptionFunc(func(p *password) {
		p.salt = salt
	})
}

func HashPassword(value string, opts ...passwordOpt) (string, error) {
	p := &password{
		cost: bcrypt.DefaultCost,
	}

	for _, opt := range opts {
		opt.configurePassword(p)
	}

	bytes, err := bcrypt.GenerateFromPassword(p.getValue(value), p.cost)
	return string(bytes), err
}

func CheckPasswordHash(hash string, pass string, opts ...passwordOpt) bool {
	p := &password{
		cost: bcrypt.DefaultCost,
	}

	for _, opt := range opts {
		opt.configurePassword(p)
	}

	err := bcrypt.CompareHashAndPassword([]byte(hash), p.getValue(pass))
	return err == nil
}
