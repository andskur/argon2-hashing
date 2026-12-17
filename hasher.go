package argon2

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	xargon2 "golang.org/x/crypto/argon2"
)

const (
	// RecommendedTime is the default Argon2id time cost (iterations),
	// matching RFC 9106 Section 4.
	RecommendedTime uint32 = 3

	// RecommendedMemory is the default Argon2id memory cost in KiB (64 MiB),
	// matching RFC 9106 Section 4.
	RecommendedMemory uint32 = 64 * 1024

	// RecommendedThreads is the default Argon2id parallelism (lanes),
	// matching RFC 9106 Section 4.
	RecommendedThreads uint8 = 4
)

const (
	defaultSaltLen uint32 = 16
	defaultKeyLen  uint32 = 32

	minSaltLen     uint32 = 8
	maxSaltLen     uint32 = 64
	minKeyLenRead  uint32 = 16
	minKeyLenWrite uint32 = 32
	maxKeyLen      uint32 = 64

	defaultMaxMemoryKB   uint32 = 2 * 1024 * 1024 // 2 GiB in KiB
	defaultMaxTime       uint32 = 32
	defaultMaxThreads    uint8  = 64
	defaultMaxBcryptCost int    = 16
	defaultMaxHashLen    int    = 512
)

// Hasher configures Argon2id hashing, verification, peppering, bcrypt
// migration, and resource limits. A nil *Hasher behaves identically to the
// zero-value Hasher{}. Once configured, a Hasher is safe for concurrent use.
type Hasher struct {
	Time     uint32 // 0 means RecommendedTime
	MemoryKB uint32 // 0 means RecommendedMemory
	Threads  uint8  // 0 means RecommendedThreads
	SaltLen  uint32 // 0 means 16
	KeyLen   uint32 // 0 means 32; minimum 32 on write

	Pepper        *Pepper
	RequirePepper bool
	AcceptBcrypt  bool
	Limits        Limits // zero value means DefaultLimits
}

// Pepper configures an application-wide secret key applied to passwords
// before Argon2id hashing, with optional retired keys for rotation.
type Pepper struct {
	ID       string            // 1 to 16 chars, [a-z0-9-]
	Key      []byte            // at least 32 bytes
	Previous map[string][]byte // retired keys by ID, read-only
}

// Limits sets upper bounds on parsed and generated hashes to prevent denial
// of service from excessive memory, time, parallelism, or input size.
// Zero fields use the package defaults regardless of changes to DefaultLimits.
type Limits struct {
	MaxMemoryKB   uint32 // default 2 GiB (2*1024*1024 KiB)
	MaxTime       uint32 // default 32
	MaxThreads    uint8  // default 64
	MaxBcryptCost int    // default 16
	MaxHashLen    int    // default 512
}

// DefaultLimits holds the default resource limits enforced by Hasher.
// Zero fields in Hasher.Limits fall back to internal default constants, so
// mutating DefaultLimits does not weaken zero-value Hasher limits.
var DefaultLimits = Limits{
	MaxMemoryKB:   defaultMaxMemoryKB,
	MaxTime:       defaultMaxTime,
	MaxThreads:    defaultMaxThreads,
	MaxBcryptCost: defaultMaxBcryptCost,
	MaxHashLen:    defaultMaxHashLen,
}

type resolvedConfig struct {
	timeCost      uint32
	memoryKB      uint32
	threads       uint8
	saltLen       uint32
	keyLen        uint32
	pepper        *Pepper
	requirePepper bool
	acceptBcrypt  bool
	limits        Limits
}

func resolveHasher(h *Hasher) (resolvedConfig, error) {
	var cfg Hasher
	if h != nil {
		cfg = *h
	}

	limits, err := resolveLimits(cfg.Limits)
	if err != nil {
		return resolvedConfig{}, err
	}

	timeCost := cfg.Time
	if timeCost == 0 {
		timeCost = RecommendedTime
	}
	memoryKB := cfg.MemoryKB
	if memoryKB == 0 {
		memoryKB = RecommendedMemory
	}
	threads := cfg.Threads
	if threads == 0 {
		threads = RecommendedThreads
	}
	saltLen := cfg.SaltLen
	if saltLen == 0 {
		saltLen = defaultSaltLen
	}
	keyLen := cfg.KeyLen
	if keyLen == 0 {
		keyLen = defaultKeyLen
	}

	return resolvedConfig{
		timeCost:      timeCost,
		memoryKB:      memoryKB,
		threads:       threads,
		saltLen:       saltLen,
		keyLen:        keyLen,
		pepper:        cfg.Pepper,
		requirePepper: cfg.RequirePepper,
		acceptBcrypt:  cfg.AcceptBcrypt,
		limits:        limits,
	}, nil
}

func resolveLimits(l Limits) (Limits, error) {
	if l.MaxBcryptCost < 0 || l.MaxHashLen < 0 {
		return Limits{}, ErrInvalidParams
	}
	if l.MaxMemoryKB == 0 {
		l.MaxMemoryKB = defaultMaxMemoryKB
	}
	if l.MaxTime == 0 {
		l.MaxTime = defaultMaxTime
	}
	if l.MaxThreads == 0 {
		l.MaxThreads = defaultMaxThreads
	}
	if l.MaxBcryptCost == 0 {
		l.MaxBcryptCost = defaultMaxBcryptCost
	}
	if l.MaxHashLen == 0 {
		l.MaxHashLen = defaultMaxHashLen
	}
	return l, nil
}

// NewHash hashes password with Argon2id using h's configured parameters and
// returns the PHC-encoded string. It validates Limits, Pepper, and all cost
// and length bounds before generating the random salt.
func (h *Hasher) NewHash(password string) (string, error) {
	cfg, err := resolveHasher(h)
	if err != nil {
		return "", err
	}

	if cfg.requirePepper && cfg.pepper == nil {
		return "", ErrPepperRequired
	}
	if err := validatePepper(cfg.pepper); err != nil {
		return "", err
	}

	if cfg.threads < 1 || cfg.timeCost < 1 ||
		cfg.saltLen < minSaltLen || cfg.saltLen > maxSaltLen ||
		cfg.keyLen < minKeyLenWrite || cfg.keyLen > maxKeyLen {
		return "", ErrInvalidParams
	}
	if cfg.threads > cfg.limits.MaxThreads || cfg.timeCost > cfg.limits.MaxTime {
		return "", ErrHashTooCostly
	}
	if uint64(cfg.memoryKB) < 8*uint64(cfg.threads) {
		return "", ErrInvalidParams
	}
	if cfg.memoryKB > cfg.limits.MaxMemoryKB {
		return "", ErrHashTooCostly
	}

	pepperID, input, err := applyPepperWrite(cfg.pepper, password)
	if err != nil {
		return "", err
	}

	salt := make([]byte, cfg.saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	key := xargon2.IDKey(input, salt, cfg.timeCost, cfg.memoryKB, cfg.threads, cfg.keyLen)
	encoded := encodePHC(cfg.memoryKB, cfg.timeCost, cfg.threads, pepperID, salt, key)
	if len(encoded) > cfg.limits.MaxHashLen {
		return "", ErrHashTooCostly
	}
	return encoded, nil
}

// Check verifies password against the encoded hash in constant time. It returns
// nil on match, ErrMismatchedHashAndPassword on mismatch, or an error describing
// why the hash could not be verified.
func (h *Hasher) Check(hash, password string) error {
	cfg, err := resolveHasher(h)
	if err != nil {
		return err
	}
	if err := validatePepper(cfg.pepper); err != nil {
		return err
	}
	if len(hash) > cfg.limits.MaxHashLen {
		return ErrHashTooCostly
	}

	if isBcryptPrefix(hash) {
		if !cfg.acceptBcrypt {
			return ErrUnsupportedHash
		}
		return checkBcrypt(hash, password, cfg.limits, cfg.requirePepper)
	}

	parsed, err := parseArgon2Hash(hash, cfg.limits)
	if err != nil {
		return err
	}

	input, err := applyPepperRead(cfg.pepper, cfg.requirePepper, parsed.pepperID, password)
	if err != nil {
		return err
	}

	derived := xargon2.IDKey(input, parsed.salt, parsed.time, parsed.memoryKB, parsed.threads, uint32(len(parsed.key)))
	if subtle.ConstantTimeCompare(parsed.key, derived) == 1 {
		return nil
	}
	return ErrMismatchedHashAndPassword
}

// NeedsRehash reports whether hash should be re-computed to match h's
// configured parameters, format, or pepper policy.
func (h *Hasher) NeedsRehash(hash string) (bool, error) {
	cfg, err := resolveHasher(h)
	if err != nil {
		return false, err
	}
	if err := validatePepper(cfg.pepper); err != nil {
		return false, err
	}
	if len(hash) > cfg.limits.MaxHashLen {
		return false, ErrHashTooCostly
	}

	if isBcryptPrefix(hash) {
		if !cfg.acceptBcrypt {
			return false, ErrUnsupportedHash
		}
		return needsRehashBcrypt(hash, cfg.limits)
	}

	parsed, err := parseArgon2Hash(hash, cfg.limits)
	if err != nil {
		return false, err
	}

	if parsed.legacy {
		return true, nil
	}
	if parsed.time != cfg.timeCost ||
		parsed.memoryKB != cfg.memoryKB ||
		parsed.threads != cfg.threads ||
		uint32(len(parsed.key)) != cfg.keyLen {
		return true, nil
	}
	if pepperNeedsRehash(cfg.pepper, cfg.requirePepper, parsed.pepperID) {
		return true, nil
	}
	return false, nil
}

// Cost returns the Argon2id time, memory (in KiB), and threads parameters
// encoded in hash. It returns ErrUnsupportedHash for bcrypt hashes even when
// AcceptBcrypt is true.
func (h *Hasher) Cost(hash string) (time, memoryKB uint32, threads uint8, err error) {
	cfg, err := resolveHasher(h)
	if err != nil {
		return 0, 0, 0, err
	}
	if len(hash) > cfg.limits.MaxHashLen {
		return 0, 0, 0, ErrHashTooCostly
	}
	if isBcryptPrefix(hash) {
		return 0, 0, 0, ErrUnsupportedHash
	}

	parsed, err := parseArgon2Hash(hash, cfg.limits)
	if err != nil {
		return 0, 0, 0, err
	}
	return parsed.time, parsed.memoryKB, parsed.threads, nil
}

type parsedHash struct {
	time     uint32
	memoryKB uint32
	threads  uint8
	salt     []byte
	key      []byte
	pepperID string
	legacy   bool
}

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

// parseArgon2Hash parses an Argon2id PHC string with basic structural and cost
// bounds checks. Full strict parsing and legacy v0.1 support live in SF-314.
func parseArgon2Hash(encoded string, limits Limits) (*parsedHash, error) {
	if len(encoded) > limits.MaxHashLen {
		return nil, ErrHashTooCostly
	}
	if strings.HasPrefix(encoded, "$argon2i$") || strings.HasPrefix(encoded, "$argon2d$") {
		return nil, ErrUnsupportedHash
	}
	if strings.HasPrefix(encoded, "$") && !strings.HasPrefix(encoded, "$argon2id$") {
		return nil, ErrUnsupportedHash
	}
	if !strings.HasPrefix(encoded, "$argon2id$") {
		return nil, ErrInvalidHash
	}

	parts := strings.Split(encoded, "$")
	if len(parts) == 5 && strings.HasPrefix(parts[2], "m=") {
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

	var pepperID string
	if len(paramParts) == 4 {
		pepVal, ok := strings.CutPrefix(paramParts[3], "pepper=")
		if !ok || !isValidPepperID(pepVal) {
			return nil, ErrInvalidHash
		}
		pepperID = pepVal
	}

	if tVal < 1 || pVal < 1 || mVal < 8*pVal {
		return nil, ErrInvalidHash
	}
	if uint8(pVal) > limits.MaxThreads || uint32(tVal) > limits.MaxTime || uint32(mVal) > limits.MaxMemoryKB {
		return nil, ErrHashTooCostly
	}

	if !isStrictRawStdBase64(parts[4]) || !isStrictRawStdBase64(parts[5]) {
		return nil, ErrInvalidHash
	}
	if base64.RawStdEncoding.DecodedLen(len(parts[4])) > int(maxSaltLen) ||
		base64.RawStdEncoding.DecodedLen(len(parts[5])) > int(maxKeyLen) {
		return nil, ErrInvalidHash
	}

	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(salt) < int(minSaltLen) || len(salt) > int(maxSaltLen) {
		return nil, ErrInvalidHash
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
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
