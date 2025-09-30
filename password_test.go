package crypto_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"ella.to/crypto"
)

func TestPassword(t *testing.T) {
	t.Parallel()

	password := "password"
	slat := "slat"

	hash, err := crypto.HashPassword(password, crypto.WithSalt(slat))
	assert.NoError(t, err)

	assert.True(t, crypto.CheckPasswordHash(hash, password, crypto.WithSalt(slat)))
	assert.False(t, crypto.CheckPasswordHash(hash, password))
	assert.False(t, crypto.CheckPasswordHash(hash, "wrong", crypto.WithSalt(slat)))
}

func TestPasswordWithPepper(t *testing.T) {
	t.Parallel()

	password := "mypassword"
	pepper := "secret_pepper"
	salt := "salt123"

	hash, err := crypto.HashPassword(password, crypto.WithPepper(pepper), crypto.WithSalt(salt))
	require.NoError(t, err)

	// Should verify with same pepper and salt
	assert.True(t, crypto.CheckPasswordHash(hash, password, crypto.WithPepper(pepper), crypto.WithSalt(salt)))

	// Should fail with wrong pepper
	assert.False(t, crypto.CheckPasswordHash(hash, password, crypto.WithPepper("wrong_pepper"), crypto.WithSalt(salt)))

	// Should fail with wrong salt
	assert.False(t, crypto.CheckPasswordHash(hash, password, crypto.WithPepper(pepper), crypto.WithSalt("wrong_salt")))

	// Should fail with no pepper
	assert.False(t, crypto.CheckPasswordHash(hash, password, crypto.WithSalt(salt)))

	// Should fail with no salt
	assert.False(t, crypto.CheckPasswordHash(hash, password, crypto.WithPepper(pepper)))
}

func TestPasswordWithCustomCost(t *testing.T) {
	t.Parallel()

	password := "testpassword"

	// Test with minimum cost (faster for testing)
	hash, err := crypto.HashPassword(password, crypto.WithCost(bcrypt.MinCost))
	require.NoError(t, err)

	assert.True(t, crypto.CheckPasswordHash(hash, password, crypto.WithCost(bcrypt.MinCost)))

	// Test with higher cost
	hash2, err := crypto.HashPassword(password, crypto.WithCost(bcrypt.DefaultCost))
	require.NoError(t, err)

	assert.True(t, crypto.CheckPasswordHash(hash2, password, crypto.WithCost(bcrypt.DefaultCost)))

	// Hashes should be different even for same password
	assert.NotEqual(t, hash, hash2)
}

func TestPasswordEmptyValues(t *testing.T) {
	t.Parallel()

	t.Run("empty password", func(t *testing.T) {
		hash, err := crypto.HashPassword("", crypto.WithSalt("salt"))
		require.NoError(t, err)

		assert.True(t, crypto.CheckPasswordHash(hash, "", crypto.WithSalt("salt")))
		assert.False(t, crypto.CheckPasswordHash(hash, "notEmpty", crypto.WithSalt("salt")))
	})

	t.Run("empty salt", func(t *testing.T) {
		password := "password"
		hash, err := crypto.HashPassword(password, crypto.WithSalt(""))
		require.NoError(t, err)

		assert.True(t, crypto.CheckPasswordHash(hash, password, crypto.WithSalt("")))
		assert.False(t, crypto.CheckPasswordHash(hash, password, crypto.WithSalt("nonempty")))
	})

	t.Run("empty pepper", func(t *testing.T) {
		password := "password"
		hash, err := crypto.HashPassword(password, crypto.WithPepper(""))
		require.NoError(t, err)

		assert.True(t, crypto.CheckPasswordHash(hash, password, crypto.WithPepper("")))
		assert.False(t, crypto.CheckPasswordHash(hash, password, crypto.WithPepper("nonempty")))
	})
}

func TestPasswordCombinations(t *testing.T) {
	t.Parallel()

	password := "complexPassword123"
	salt := "uniqueSalt"
	pepper := "secretPepper"

	// Test different combinations of options
	testCases := []struct {
		name     string
		testFunc func() (string, bool)
	}{
		{
			"no options",
			func() (string, bool) {
				hash, err := crypto.HashPassword(password)
				require.NoError(t, err)
				return hash, crypto.CheckPasswordHash(hash, password)
			},
		},
		{
			"salt only",
			func() (string, bool) {
				hash, err := crypto.HashPassword(password, crypto.WithSalt(salt))
				require.NoError(t, err)
				return hash, crypto.CheckPasswordHash(hash, password, crypto.WithSalt(salt))
			},
		},
		{
			"pepper only",
			func() (string, bool) {
				hash, err := crypto.HashPassword(password, crypto.WithPepper(pepper))
				require.NoError(t, err)
				return hash, crypto.CheckPasswordHash(hash, password, crypto.WithPepper(pepper))
			},
		},
		{
			"cost only",
			func() (string, bool) {
				hash, err := crypto.HashPassword(password, crypto.WithCost(bcrypt.MinCost))
				require.NoError(t, err)
				return hash, crypto.CheckPasswordHash(hash, password, crypto.WithCost(bcrypt.MinCost))
			},
		},
		{
			"salt and pepper",
			func() (string, bool) {
				hash, err := crypto.HashPassword(password, crypto.WithSalt(salt), crypto.WithPepper(pepper))
				require.NoError(t, err)
				return hash, crypto.CheckPasswordHash(hash, password, crypto.WithSalt(salt), crypto.WithPepper(pepper))
			},
		},
		{
			"salt and cost",
			func() (string, bool) {
				hash, err := crypto.HashPassword(password, crypto.WithSalt(salt), crypto.WithCost(bcrypt.MinCost))
				require.NoError(t, err)
				return hash, crypto.CheckPasswordHash(hash, password, crypto.WithSalt(salt), crypto.WithCost(bcrypt.MinCost))
			},
		},
		{
			"pepper and cost",
			func() (string, bool) {
				hash, err := crypto.HashPassword(password, crypto.WithPepper(pepper), crypto.WithCost(bcrypt.MinCost))
				require.NoError(t, err)
				return hash, crypto.CheckPasswordHash(hash, password, crypto.WithPepper(pepper), crypto.WithCost(bcrypt.MinCost))
			},
		},
		{
			"all options",
			func() (string, bool) {
				hash, err := crypto.HashPassword(password, crypto.WithSalt(salt), crypto.WithPepper(pepper), crypto.WithCost(bcrypt.MinCost))
				require.NoError(t, err)
				return hash, crypto.CheckPasswordHash(hash, password, crypto.WithSalt(salt), crypto.WithPepper(pepper), crypto.WithCost(bcrypt.MinCost))
			},
		},
	}

	hashes := make([]string, len(testCases))

	for i, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			hash, verified := testCase.testFunc()
			hashes[i] = hash

			// Should verify correctly
			assert.True(t, verified)
		})
	}

	// All hashes should be different
	for i := 0; i < len(hashes); i++ {
		for j := i + 1; j < len(hashes); j++ {
			assert.NotEqual(t, hashes[i], hashes[j], "hashes for %s and %s should be different", testCases[i].name, testCases[j].name)
		}
	}
}

func TestPasswordLongValues(t *testing.T) {
	t.Parallel()

	// Test with moderately long password (bcrypt has a 72 byte limit)
	// so we test with values that stay within that limit
	longPassword := strings.Repeat("a", 50)
	longSalt := strings.Repeat("s", 10)
	longPepper := strings.Repeat("p", 10)

	hash, err := crypto.HashPassword(longPassword, crypto.WithSalt(longSalt), crypto.WithPepper(longPepper))
	require.NoError(t, err)

	assert.True(t, crypto.CheckPasswordHash(hash, longPassword, crypto.WithSalt(longSalt), crypto.WithPepper(longPepper)))
	assert.False(t, crypto.CheckPasswordHash(hash, longPassword+"x", crypto.WithSalt(longSalt), crypto.WithPepper(longPepper)))
}

func TestPasswordSpecialCharacters(t *testing.T) {
	t.Parallel()

	specialPasswords := []string{
		"αβγδεζ",                       // Greek letters
		"🔐🔑🗝️",                         // Emojis
		"password\n\t\r",               // Control characters
		"пароль",                       // Cyrillic
		"密码",                           // Chinese
		"!@#$%^&*()_+{}|:<>?[];',./`~", // Special ASCII
	}

	for _, password := range specialPasswords {
		t.Run("special_chars", func(t *testing.T) {
			hash, err := crypto.HashPassword(password, crypto.WithSalt("salt"))
			require.NoError(t, err)

			assert.True(t, crypto.CheckPasswordHash(hash, password, crypto.WithSalt("salt")))
		})
	}
}

func TestPasswordInvalidHash(t *testing.T) {
	t.Parallel()

	password := "password"

	// Test with invalid bcrypt hash
	invalidHashes := []string{
		"",
		"invalid",
		"$2a$10$invalid",
		"not a hash at all",
	}

	for _, invalidHash := range invalidHashes {
		t.Run("invalid_hash", func(t *testing.T) {
			result := crypto.CheckPasswordHash(invalidHash, password)
			assert.False(t, result)
		})
	}
}

func TestPasswordConsistency(t *testing.T) {
	t.Parallel()

	password := "testPassword"
	salt := "testSalt"
	pepper := "testPepper"

	// Hash the same password multiple times - hashes should be different due to bcrypt salt
	hash1, err := crypto.HashPassword(password, crypto.WithSalt(salt), crypto.WithPepper(pepper))
	require.NoError(t, err)

	hash2, err := crypto.HashPassword(password, crypto.WithSalt(salt), crypto.WithPepper(pepper))
	require.NoError(t, err)

	// Hashes should be different (bcrypt adds its own random salt)
	assert.NotEqual(t, hash1, hash2)

	// But both should verify correctly
	assert.True(t, crypto.CheckPasswordHash(hash1, password, crypto.WithSalt(salt), crypto.WithPepper(pepper)))
	assert.True(t, crypto.CheckPasswordHash(hash2, password, crypto.WithSalt(salt), crypto.WithPepper(pepper)))
}
