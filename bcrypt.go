package argon2

import (
	"errors"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const (
	bcryptHashLen        = 60
	bcryptSaltOffset     = 7
	maxBcryptPasswordLen = 72
)

// isBcryptPrefix reports whether hash starts with a supported bcrypt prefix
// ($2a$, $2b$, or $2y$).
func isBcryptPrefix(hash string) bool {
	return strings.HasPrefix(hash, "$2a$") ||
		strings.HasPrefix(hash, "$2b$") ||
		strings.HasPrefix(hash, "$2y$")
}

// parseAndValidateBcrypt checks that hash is a well-formed 60-byte bcrypt hash
// with a supported prefix ($2a$, $2b$, or $2y$) and a cost in [4, limits.MaxBcryptCost].
func parseAndValidateBcrypt(hash string, limits Limits) error {
	if !isBcryptPrefix(hash) || len(hash) != bcryptHashLen {
		return ErrInvalidHash
	}
	if hash[4] < '0' || hash[4] > '9' || hash[5] < '0' || hash[5] > '9' || hash[6] != '$' {
		return ErrInvalidHash
	}
	if !isBcryptBase64(hash[bcryptSaltOffset:]) {
		return ErrInvalidHash
	}

	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		var ice bcrypt.InvalidCostError
		if errors.As(err, &ice) && int(ice) >= bcrypt.MinCost && int(ice) > limits.MaxBcryptCost {
			return ErrHashTooCostly
		}
		return ErrInvalidHash
	}
	if cost < bcrypt.MinCost {
		return ErrInvalidHash
	}
	if cost > limits.MaxBcryptCost {
		return ErrHashTooCostly
	}
	return nil
}

// isBcryptBase64 reports whether s consists solely of characters in the bcrypt
// base64 alphabet [./A-Za-z0-9].
func isBcryptBase64(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUpper := c >= 'A' && c <= 'Z'
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isSym := c == '.' || c == '/'
		if !isUpper && !isLower && !isDigit && !isSym {
			return false
		}
	}
	return true
}

// checkBcrypt verifies a bcrypt hash against password.
//
// Standard bcrypt operates on at most the first 72 bytes of the password;
// golang.org/x/crypto/bcrypt's CompareHashAndPassword does not truncate longer
// inputs, so password is truncated to 72 bytes here to match standard bcrypt.
func checkBcrypt(hash, password string, limits Limits, requirePepper bool) error {
	if err := parseAndValidateBcrypt(hash, limits); err != nil {
		return err
	}
	if requirePepper {
		return ErrPepperRequired
	}

	pw := []byte(password)
	if len(pw) > maxBcryptPasswordLen {
		pw = pw[:maxBcryptPasswordLen]
	}

	err := bcrypt.CompareHashAndPassword([]byte(hash), pw)
	if err == nil {
		return nil
	}
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return ErrMismatchedHashAndPassword
	}
	return ErrInvalidHash
}

// needsRehashBcrypt reports whether a bcrypt hash requires rehashing.
// Valid bcrypt hashes within limits always require rehashing to Argon2id.
func needsRehashBcrypt(hash string, limits Limits) (bool, error) {
	if err := parseAndValidateBcrypt(hash, limits); err != nil {
		return false, err
	}
	return true, nil
}
