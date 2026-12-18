package argon2

// minMemoryKB is the OWASP minimum Argon2id memory cost (19 MiB = 19456 KiB)
// enforced by the package-level NewHash, NeedsRehash, and Calibrate functions.
const minMemoryKB uint32 = 19 * 1024

// NewHash hashes password with Argon2id using the given time and memoryKB cost
// parameters, RecommendedThreads (4), a 16-byte random salt, and a 32-byte
// derived key, returning the PHC-encoded string.
//
// Both time and memoryKB must be explicitly specified: time must be at least 1
// and memoryKB must be at least 19 MiB (19456 KiB, OWASP minimum). This floor
// catches values passed in MiB by mistake (such as 64 instead of 65536),
// returning ErrInvalidParams; callers that need lower memory can use [Hasher].
// Values exceeding the default limits return ErrHashTooCostly.
func NewHash(password string, time, memoryKB uint32) (string, error) {
	if err := validateCostArgs(time, memoryKB); err != nil {
		return "", err
	}
	return (&Hasher{
		Time:     time,
		MemoryKB: memoryKB,
		Threads:  RecommendedThreads,
	}).NewHash(password)
}

// Check verifies password against the encoded hash in constant time. It reads
// PHC Argon2id hashes and legacy v0.1 hashes. Unsupported hash formats (such as
// bcrypt, argon2i, argon2d, unknown PHC prefixes, or keyid/data parameters)
// return ErrUnsupportedHash.
func Check(hash, password string) error {
	return (&Hasher{}).Check(hash, password)
}

// Cost returns the Argon2id time, memory (in KiB), and threads parameters
// encoded in hash. It reads PHC Argon2id hashes and legacy v0.1 hashes.
func Cost(hash string) (time, memoryKB uint32, threads uint8, err error) {
	return (&Hasher{}).Cost(hash)
}

// NeedsRehash reports whether hash should be re-computed to match PHC format,
// RecommendedThreads (4), a 32-byte key length, and the given time and
// memoryKB cost parameters. It returns true for legacy v0.1 hashes and
// ErrUnsupportedHash for unsupported variants such as argon2i, argon2d, or
// bcrypt.
//
// Both time and memoryKB must be explicitly specified: time must be at least 1
// and memoryKB must be at least 19 MiB (19456 KiB, OWASP minimum). This floor
// catches values passed in MiB by mistake (such as 64 instead of 65536),
// returning ErrInvalidParams; callers that need lower memory can use [Hasher].
// Values exceeding the default limits return ErrHashTooCostly.
func NeedsRehash(hash string, time, memoryKB uint32) (bool, error) {
	if err := validateCostArgs(time, memoryKB); err != nil {
		return false, err
	}
	return (&Hasher{
		Time:     time,
		MemoryKB: memoryKB,
		Threads:  RecommendedThreads,
	}).NeedsRehash(hash)
}

func validateCostArgs(timeCost, memoryKB uint32) error {
	if timeCost < 1 || memoryKB < minMemoryKB {
		return ErrInvalidParams
	}
	if timeCost > defaultMaxTime || memoryKB > defaultMaxMemoryKB {
		return ErrHashTooCostly
	}
	return nil
}
