// Package argon2 provides Argon2id password hashing and constant-time
// verification via [NewHash] and [Check], alongside [Cost], [Calibrate], and
// [NeedsRehash] following the Go API accepted in golang/go#16971.
//
// Hashes are encoded in the standard PHC string format
// ($argon2id$v=19$m=...,t=...,p=...$salt$hash), while [Check] and [Cost] also
// verify legacy v0.1 strings. For advanced configuration, [Hasher] adds
// opt-in bcrypt migration ([Hasher.AcceptBcrypt]), HMAC-SHA256 peppering with
// key rotation ([Pepper]), and configurable resource bounds ([Limits]).
//
// The v0.1 API ([GenerateFromPassword], [CompareHashAndPassword], [Params],
// [DefaultParams], and [GenerateRandomBytes]) is retained as deprecated
// wrappers for existing callers.
package argon2

import (
	"crypto/rand"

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
//
// Deprecated: Use [Hasher] or [NewHash] instead.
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
//
// Deprecated: Use [RecommendedTime], [RecommendedMemory], and [RecommendedThreads]
// with [NewHash] or a zero-value [Hasher] instead.
var DefaultParams = &Params{
	Memory:      64 * 1024,
	Iterations:  3,
	Parallelism: 2,
	SaltLength:  16,
	KeyLength:   32,
}

// GenerateFromPassword returns the derived key of the password using the
// parameters provided, encoded in PHC string format.
//
// Deprecated: Use [NewHash] or [Hasher.NewHash] instead.
func GenerateFromPassword(password []byte, p *Params) ([]byte, error) {
	if p == nil {
		return nil, ErrInvalidParams
	}
	if err := p.Check(); err != nil {
		return nil, err
	}
	if p.SaltLength > maxSaltLenWrite || p.KeyLength > maxKeyLen ||
		uint64(p.Memory) < 8*uint64(p.Parallelism) {
		return nil, ErrInvalidParams
	}
	if p.Memory > defaultMaxMemoryKB || p.Iterations > defaultMaxTime || p.Parallelism > defaultMaxThreads {
		return nil, ErrHashTooCostly
	}

	// Generate a cryptographically secure random salt
	salt, err := GenerateRandomBytes(p.SaltLength)
	if err != nil {
		return nil, err
	}

	// Pass the byte array password, salt and parameters to the argon2.IDKey
	// function. This will generate a hash of the password using the Argon2id variation.
	key := argon2.IDKey(password, salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)

	return []byte(encodePHC(p.Memory, p.Iterations, p.Parallelism, "", salt, key)), nil
}

// GenerateRandomBytes returns securely generated random bytes.
// It will return an error if the system's secure random
// number generator fails to function correctly, in which
// case the caller should not continue.
//
// Deprecated: Use crypto/rand.Read instead.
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
//
// Deprecated: Use [Check] or [Hasher.Check] instead.
func CompareHashAndPassword(hash, password []byte) error {
	return Check(string(hash), string(password))
}

// Check checks that the parameters are valid for input into the
// argon2 key derivation function.
//
// Deprecated: Parameter validation is performed automatically by [NewHash] and
// [Hasher.NewHash].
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
