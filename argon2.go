// Package argon2 provides a convenience wrapper around Go's argon2 package.
// Currently supported only Argon2id.
// Argon2 was the winner of the Password Hashing Competition
// that makes it easier to securely derive strong keys from weak
// inputs (i.e. user passwords).
// The package provides password generation, constant-time comparison and
// parameter upgrading for argon2 derived keys.
package argon2

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// Constants for validate incoming Params.
const (
	minMemoryValue = 8 * 1024 // the minimum allowed memory amount
	minKeyLength   = 16       // the minimum derived key length in bytes
	minSaltLength  = 8        // the minimum allowed salt length in bytes
)

// Params describes the input parameters to the argon2 key derivation function.
// The iterations parameter specifies the number of passes over the memory and the
// memory parameter specifies the size of the memory in KiB. For example
// memory=64*1024 sets the memory cost to ~64 MB. The number of parallelism can be
// adjusted to the number of available CPUs. The cost parameters should be
// increased as memory latency and CPU parallelism increases. Remember to get a
// good random salt.
type Params struct {
	Memory      uint32 // The amount of memory used by the algorithm (kibibytes)
	Iterations  uint32 // The number of iterations (passes) over the memory
	Parallelism uint8  // The number of threads (lanes) used by the algorithm
	SaltLength  uint32 // Length of the random salt. 16 bytes is recommended for password hashing
	KeyLength   uint32 // Length of the generated key (password hash). 16 bytes or more is recommended
}

// DefaultParams provides sensible default inputs into
// the argon2 function for interactive use.
// The default key length is 256 bits.
var DefaultParams = &Params{
	Memory:      64 * 1024,
	Iterations:  3,
	Parallelism: 2,
	SaltLength:  16,
	KeyLength:   32,
}

// GenerateFromPassword returns the derived key of the password using the
// parameters provided. The parameters are prepended to the derived key and
// separated by the "$" character
func GenerateFromPassword(password []byte, p *Params) ([]byte, error) {
	// Generate a cryptographically secure random salt
	salt, err := GenerateRandomBytes(p.SaltLength)
	if err != nil {
		return nil, err
	}

	if err := p.Check(); err != nil {
		return nil, err
	}

	// Pass the byte array password, salt and parameters to the argon2.IDKey
	// function. This will generate a hash of the password using the Argon2id variation.
	key := argon2.IDKey(password, salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)

	// Encode salt and hashed password to Base64
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(key)

	// Prepend the params and the salt to the derived key,
	// each separated by a "$" character.
	return []byte(fmt.Sprintf("argon2id$%d$%d$%d$%d$%s$%s", argon2.Version, p.Memory, p.Iterations, p.Parallelism, b64Salt, b64Hash)), nil
}

// GenerateRandomBytes returns securely generated random bytes.
// It will return an error if the system's secure random
// number generator fails to function correctly, in which
// case the caller should not continue.
func GenerateRandomBytes(n uint32) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}

	return b, nil
}

// CompareHashAndPassword compares a derived key with the possible cleartext
// equivalent. The parameters used in the provided derived key are used.
// The comparison performed by this function is constant-time. It returns nil
// on success, and an error if the derived keys do not match.
func CompareHashAndPassword(hash, password []byte) error {
	return (&Hasher{}).Check(string(hash), string(password))
}

// decodeHash extracts the parameters, salt and derived key from the
// provided hash. It returns an error if the hash format is invalid and/or
// the parameters are invalid.
func decodeHash(encodedHash []byte) (p *Params, salt, hash []byte, err error) {
	parsed, err := parseArgon2Hash(string(encodedHash), DefaultLimits)
	if err != nil {
		return nil, nil, nil, err
	}
	p = &Params{
		Memory:      parsed.memoryKB,
		Iterations:  parsed.time,
		Parallelism: parsed.threads,
		SaltLength:  uint32(len(parsed.salt)),
		KeyLength:   uint32(len(parsed.key)),
	}
	return p, parsed.salt, parsed.key, nil
}

// Check checks that the parameters are valid for input into the
// argon2 key derivation function.
func (p *Params) Check() error {
	// Validate Memory
	if p.Memory < minMemoryValue {
		return ErrInvalidParams
	}

	// Validate Iterations
	if p.Iterations < 1 {
		return ErrInvalidParams
	}

	// Validate Parallelism
	if p.Parallelism < 1 {
		return ErrInvalidParams
	}

	// Validate salt length
	if p.SaltLength < minSaltLength {
		return ErrInvalidParams
	}

	// Validate key length
	if p.KeyLength < minKeyLength {
		return ErrInvalidParams
	}

	return nil
}
