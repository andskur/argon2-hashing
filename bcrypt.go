package argon2

import "strings"

// isBcryptPrefix reports whether hash starts with a supported bcrypt prefix
// ($2a$, $2b$, or $2y$).
func isBcryptPrefix(hash string) bool {
	return strings.HasPrefix(hash, "$2a$") ||
		strings.HasPrefix(hash, "$2b$") ||
		strings.HasPrefix(hash, "$2y$")
}

// checkBcrypt verifies a bcrypt hash against password.
// Full bcrypt verification is implemented in SF-318.
func checkBcrypt(hash, password string, limits Limits, requirePepper bool) error {
	return ErrUnsupportedHash
}

// needsRehashBcrypt reports whether a bcrypt hash requires rehashing.
// Full bcrypt support is implemented in SF-318.
func needsRehashBcrypt(hash string, limits Limits) (bool, error) {
	return false, ErrUnsupportedHash
}
