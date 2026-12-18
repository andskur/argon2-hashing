package argon2

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	xargon2 "golang.org/x/crypto/argon2"
)

type parsedHash struct {
	time     uint32
	memoryKB uint32
	threads  uint8
	salt     []byte
	key      []byte
	pepperID string
	legacy   bool
}

// encodePHC formats an Argon2id hash in PHC string format using unpadded
// standard base64 and parameters ordered m, t, p (with optional pepper last).
func encodePHC(memoryKB, timeCost uint32, threads uint8, pepperID string, salt, key []byte) string {
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Key := base64.RawStdEncoding.EncodeToString(key)
	if pepperID != "" {
		return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d,pepper=%s$%s$%s",
			xargon2.Version, memoryKB, timeCost, threads, pepperID, b64Salt, b64Key)
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		xargon2.Version, memoryKB, timeCost, threads, b64Salt, b64Key)
}

// parseArgon2Hash parses an Argon2id hash in either PHC format or v0.1 legacy
// format, enforcing length, syntax, version, parameter, cost, and base64 bounds
// before any hashing occurs.
func parseArgon2Hash(encoded string, limits Limits) (*parsedHash, error) {
	if len(encoded) > limits.MaxHashLen {
		return nil, ErrHashTooCostly
	}
	if strings.HasPrefix(encoded, "$") {
		return parsePHC(encoded, limits)
	}
	return parseLegacy(encoded, limits)
}

func parsePHC(encoded string, limits Limits) (*parsedHash, error) {
	if strings.HasPrefix(encoded, "$argon2i$") || strings.HasPrefix(encoded, "$argon2d$") {
		return nil, ErrUnsupportedHash
	}
	if !strings.HasPrefix(encoded, "$argon2id$") {
		if idx := strings.IndexByte(encoded[1:], '$'); idx > 0 {
			return nil, ErrUnsupportedHash
		}
		return nil, ErrInvalidHash
	}

	parts := strings.Split(encoded, "$")
	if len(parts) == 5 && strings.HasPrefix(parts[2], "m=") {
		// PHC strings without a v= segment specify Argon2 version 0x10 (16).
		return nil, ErrIncompatibleVersion
	}
	if len(parts) != 6 {
		return nil, ErrInvalidHash
	}

	verStr, ok := strings.CutPrefix(parts[2], "v=")
	if !ok {
		return nil, ErrInvalidHash
	}
	ver, err := parseStrictUint(verStr, 32)
	if err != nil {
		return nil, ErrInvalidHash
	}
	if ver != xargon2.Version {
		return nil, ErrIncompatibleVersion
	}

	paramParts := strings.Split(parts[3], ",")
	for _, pp := range paramParts {
		if strings.HasPrefix(pp, "keyid=") || strings.HasPrefix(pp, "data=") {
			return nil, ErrUnsupportedHash
		}
	}
	if len(paramParts) != 3 && len(paramParts) != 4 {
		return nil, ErrInvalidHash
	}

	mStr, ok := strings.CutPrefix(paramParts[0], "m=")
	if !ok {
		return nil, ErrInvalidHash
	}
	tStr, ok := strings.CutPrefix(paramParts[1], "t=")
	if !ok {
		return nil, ErrInvalidHash
	}
	pStr, ok := strings.CutPrefix(paramParts[2], "p=")
	if !ok {
		return nil, ErrInvalidHash
	}

	var pepperID string
	if len(paramParts) == 4 {
		pepVal, ok := strings.CutPrefix(paramParts[3], "pepper=")
		if !ok || !isValidPepperID(pepVal) {
			return nil, ErrInvalidHash
		}
		pepperID = pepVal
	}

	return buildParsedHash(mStr, tStr, pStr, pepperID, parts[4], parts[5], false, limits)
}

func parseLegacy(encoded string, limits Limits) (*parsedHash, error) {
	if strings.HasPrefix(encoded, "argon2i$") || strings.HasPrefix(encoded, "argon2d$") {
		return nil, ErrUnsupportedHash
	}
	if !strings.HasPrefix(encoded, "argon2id$") {
		return nil, ErrInvalidHash
	}

	parts := strings.Split(encoded, "$")
	if len(parts) != 7 {
		return nil, ErrInvalidHash
	}

	ver, err := parseStrictUint(parts[1], 32)
	if err != nil {
		return nil, ErrInvalidHash
	}
	if ver != xargon2.Version {
		return nil, ErrIncompatibleVersion
	}

	return buildParsedHash(parts[2], parts[3], parts[4], "", parts[5], parts[6], true, limits)
}

func buildParsedHash(mStr, tStr, pStr, pepperID, saltStr, keyStr string, legacy bool, limits Limits) (*parsedHash, error) {
	mVal, err := parseStrictUint(mStr, 32)
	if err != nil {
		return nil, ErrInvalidHash
	}
	tVal, err := parseStrictUint(tStr, 32)
	if err != nil {
		return nil, ErrInvalidHash
	}
	pVal, err := parseStrictUint(pStr, 8)
	if err != nil {
		return nil, ErrInvalidHash
	}

	if tVal < 1 || pVal < 1 || mVal < 8*pVal {
		return nil, ErrInvalidHash
	}
	if uint8(pVal) > limits.MaxThreads || uint32(tVal) > limits.MaxTime || uint32(mVal) > limits.MaxMemoryKB {
		return nil, ErrHashTooCostly
	}

	if !isStrictRawStdBase64(saltStr) || !isStrictRawStdBase64(keyStr) {
		return nil, ErrInvalidHash
	}
	if base64.RawStdEncoding.DecodedLen(len(saltStr)) > int(maxSaltLenRead) ||
		base64.RawStdEncoding.DecodedLen(len(keyStr)) > int(maxKeyLen) {
		return nil, ErrInvalidHash
	}

	salt, err := base64.RawStdEncoding.Strict().DecodeString(saltStr)
	if err != nil || len(salt) < int(minSaltLen) || len(salt) > int(maxSaltLenRead) {
		return nil, ErrInvalidHash
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(keyStr)
	if err != nil || len(key) < int(minKeyLenRead) || len(key) > int(maxKeyLen) {
		return nil, ErrInvalidHash
	}

	return &parsedHash{
		time:     uint32(tVal),
		memoryKB: uint32(mVal),
		threads:  uint8(pVal),
		salt:     salt,
		key:      key,
		pepperID: pepperID,
		legacy:   legacy,
	}, nil
}

// parseStrictUint parses a canonical unsigned decimal integer with no leading
// zeros (except "0" itself).
func parseStrictUint(s string, bitSize int) (uint64, error) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, ErrInvalidHash
	}
	v, err := strconv.ParseUint(s, 10, bitSize)
	if err != nil {
		return 0, ErrInvalidHash
	}
	return v, nil
}

// isStrictRawStdBase64 reports whether s is non-empty and consists solely of
// standard unpadded base64 characters [A-Za-z0-9+/], rejecting CR/LF, '=', and
// whitespace that encoding/base64 otherwise skips.
func isStrictRawStdBase64(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUpper := c >= 'A' && c <= 'Z'
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isSym := c == '+' || c == '/'
		if !isUpper && !isLower && !isDigit && !isSym {
			return false
		}
	}
	return true
}
