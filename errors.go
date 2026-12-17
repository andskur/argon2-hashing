package argon2

import "errors"

// ErrInvalidHash is returned when the encoded hash is not in the expected
// format or contains malformed parameters, salt, or key bytes.
var ErrInvalidHash = errors.New("argon2: the encoded hash is not in the correct format")

// ErrInvalidParams is returned when the Argon2 cost parameters, salt length,
// key length, pepper configuration, or limits are invalid.
var ErrInvalidParams = errors.New("argon2: the parameters provided are invalid")

// ErrIncompatibleVersion is returned when the version of the provided Argon2
// hash is incompatible with the supported Argon2 version.
var ErrIncompatibleVersion = errors.New("argon2: incompatible version of argon2")

// ErrMismatchedHashAndPassword is returned when a password does not match the
// provided hash.
var ErrMismatchedHashAndPassword = errors.New("argon2: the hashed password does not match the hash of the given password")

// ErrUnsupportedHash is returned when the hash uses an unsupported algorithm,
// variant, or PHC parameter (such as argon2i, argon2d, keyid, data, or bcrypt
// when AcceptBcrypt is false).
var ErrUnsupportedHash = errors.New("argon2: unsupported hash format")

// ErrHashTooCostly is returned when a hash or requested parameters exceed the
// configured Limits.
var ErrHashTooCostly = errors.New("argon2: hash cost exceeds configured limits")

// ErrUnknownPepper is returned when a hash references a pepper key identifier
// that is not present in the configured Pepper or when no Pepper is set.
var ErrUnknownPepper = errors.New("argon2: unknown pepper key identifier")

// ErrPepperRequired is returned when RequirePepper is enabled and an
// unpeppered hash is verified or hashed without a configured Pepper.
var ErrPepperRequired = errors.New("argon2: a peppered hash is required")

// ErrCalibration is returned by Calibrate when the target duration is shorter
// than a single pass at the requested memory cost.
var ErrCalibration = errors.New("argon2: target duration is too short for the given memory cost")
