package argon2

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestSentinelErrors(t *testing.T) {
	// Original v0.1 error messages must remain unchanged.
	exactMessages := []struct {
		name string
		err  error
		want string
	}{
		{"ErrInvalidHash", ErrInvalidHash, "argon2: the encoded hash is not in the correct format"},
		{"ErrInvalidParams", ErrInvalidParams, "argon2: the parameters provided are invalid"},
		{"ErrIncompatibleVersion", ErrIncompatibleVersion, "argon2: incompatible version of argon2"},
		{"ErrMismatchedHashAndPassword", ErrMismatchedHashAndPassword, "argon2: the hashed password does not match the hash of the given password"},
	}
	for _, tc := range exactMessages {
		if tc.err == nil {
			t.Fatalf("%s is nil", tc.name)
		}
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("%s.Error() = %q, want %q", tc.name, got, tc.want)
		}
	}

	all := []struct {
		name string
		err  error
	}{
		{"ErrInvalidHash", ErrInvalidHash},
		{"ErrInvalidParams", ErrInvalidParams},
		{"ErrIncompatibleVersion", ErrIncompatibleVersion},
		{"ErrMismatchedHashAndPassword", ErrMismatchedHashAndPassword},
		{"ErrUnsupportedHash", ErrUnsupportedHash},
		{"ErrHashTooCostly", ErrHashTooCostly},
		{"ErrUnknownPepper", ErrUnknownPepper},
		{"ErrPepperRequired", ErrPepperRequired},
		{"ErrCalibration", ErrCalibration},
	}

	seen := make(map[string]string, len(all))
	for i, tc := range all {
		if tc.err == nil {
			t.Fatalf("%s is nil", tc.name)
		}
		if !errors.Is(tc.err, tc.err) {
			t.Errorf("errors.Is(%s, %s) = false", tc.name, tc.name)
		}
		msg := tc.err.Error()
		if !strings.HasPrefix(msg, "argon2: ") {
			t.Errorf("%s message %q missing 'argon2: ' prefix", tc.name, msg)
		}
		if prev, ok := seen[msg]; ok {
			t.Errorf("%s and %s share message %q", prev, tc.name, msg)
		}
		seen[msg] = tc.name

		for j, other := range all {
			if i != j && errors.Is(tc.err, other.err) {
				t.Errorf("errors.Is(%s, %s) = true, want false", tc.name, other.name)
			}
		}
	}
}

func TestDefaultsAndConstants(t *testing.T) {
	if RecommendedTime != 3 {
		t.Errorf("RecommendedTime = %d, want 3", RecommendedTime)
	}
	if RecommendedMemory != 64*1024 {
		t.Errorf("RecommendedMemory = %d, want %d", RecommendedMemory, 64*1024)
	}
	if RecommendedThreads != 4 {
		t.Errorf("RecommendedThreads = %d, want 4", RecommendedThreads)
	}
	if DefaultLimits.MaxMemoryKB != 2*1024*1024 {
		t.Errorf("DefaultLimits.MaxMemoryKB = %d, want %d", DefaultLimits.MaxMemoryKB, 2*1024*1024)
	}
	if DefaultLimits.MaxTime != 32 {
		t.Errorf("DefaultLimits.MaxTime = %d, want 32", DefaultLimits.MaxTime)
	}
	if DefaultLimits.MaxThreads != 64 {
		t.Errorf("DefaultLimits.MaxThreads = %d, want 64", DefaultLimits.MaxThreads)
	}
	if DefaultLimits.MaxBcryptCost != 16 {
		t.Errorf("DefaultLimits.MaxBcryptCost = %d, want 16", DefaultLimits.MaxBcryptCost)
	}
	if DefaultLimits.MaxHashLen != 512 {
		t.Errorf("DefaultLimits.MaxHashLen = %d, want 512", DefaultLimits.MaxHashLen)
	}
}

func TestDefaultLimitsMutationResistance(t *testing.T) {
	orig := DefaultLimits
	t.Cleanup(func() {
		DefaultLimits = orig
	})

	DefaultLimits = Limits{
		MaxMemoryKB:   100 * 1024 * 1024,
		MaxTime:       1000,
		MaxThreads:    255,
		MaxBcryptCost: 31,
		MaxHashLen:    100000,
	}

	var nilHasher *Hasher
	zeroHasher := &Hasher{}

	// Excessive time above internal default (32) must still fail on nil and zero Hasher.
	overTimeHash := "$argon2id$v=19$m=64,t=33,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	overLenHash := "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$" + strings.Repeat("A", 513)

	for _, h := range []*Hasher{nilHasher, zeroHasher} {
		if err := h.Check(overTimeHash, "password"); !errors.Is(err, ErrHashTooCostly) {
			t.Errorf("Check(overTimeHash) err = %v, want ErrHashTooCostly", err)
		}
		if _, err := h.NeedsRehash(overLenHash); !errors.Is(err, ErrHashTooCostly) {
			t.Errorf("NeedsRehash(overLenHash) err = %v, want ErrHashTooCostly", err)
		}
		if _, _, _, err := h.Cost(overTimeHash); !errors.Is(err, ErrHashTooCostly) {
			t.Errorf("Cost(overTimeHash) err = %v, want ErrHashTooCostly", err)
		}
	}

	if _, err := (&Hasher{Time: 33, MemoryKB: 64, Threads: 1}).NewHash("password"); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("NewHash(Time: 33) err = %v, want ErrHashTooCostly", err)
	}
}

func TestNilAndZeroHasherRoundTrip(t *testing.T) {
	var nilH *Hasher
	zeroH := &Hasher{}

	hash, err := nilH.NewHash("correct horse battery staple")
	if err != nil {
		t.Fatalf("nilH.NewHash() unexpected error: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("nilH.NewHash() = %q, want default PHC prefix", hash)
	}
	parts := strings.Split(hash, "$")
	if len(parts) != 6 {
		t.Fatalf("nilH.NewHash() = %q, got %d segments, want 6", hash, len(parts))
	}
	if strings.Contains(parts[4], "=") || strings.Contains(parts[5], "=") {
		t.Fatalf("nilH.NewHash() = %q, salt or key contains base64 padding", hash)
	}

	if err := nilH.Check(hash, "correct horse battery staple"); err != nil {
		t.Errorf("nilH.Check(valid) = %v, want nil", err)
	}
	if err := zeroH.Check(hash, "correct horse battery staple"); err != nil {
		t.Errorf("zeroH.Check(valid) = %v, want nil", err)
	}
	if err := nilH.Check(hash, "wrong password"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("nilH.Check(wrong) = %v, want ErrMismatchedHashAndPassword", err)
	}

	rehash, err := nilH.NeedsRehash(hash)
	if err != nil {
		t.Fatalf("nilH.NeedsRehash() unexpected error: %v", err)
	}
	if rehash {
		t.Errorf("nilH.NeedsRehash() = true, want false")
	}

	tm, mem, thr, err := nilH.Cost(hash)
	if err != nil {
		t.Fatalf("nilH.Cost() unexpected error: %v", err)
	}
	if tm != RecommendedTime || mem != RecommendedMemory || thr != RecommendedThreads {
		t.Errorf("nilH.Cost() = (%d, %d, %d), want (%d, %d, %d)",
			tm, mem, thr, RecommendedTime, RecommendedMemory, RecommendedThreads)
	}
}

func TestReferenceVectors(t *testing.T) {
	vectors := []struct {
		phc string
		t   uint32
		m   uint32
		p   uint8
	}{
		{"$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", 2, 65536, 1},
		{"$argon2id$v=19$m=262144,t=2,p=1$c29tZXNhbHQ$eP4eyR+zqlZX1y5xCFTkw9m5GYx0L5YWwvCFvtlbLow", 2, 262144, 1},
		{"$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4", 2, 256, 1},
		{"$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc", 2, 256, 2},
		{"$argon2id$v=19$m=65536,t=1,p=1$c29tZXNhbHQ$9qWtwbpyPd3vm1rB1GThgPzZ3/ydHL92zKL+15XZypg", 1, 65536, 1},
		{"$argon2id$v=19$m=65536,t=4,p=1$c29tZXNhbHQ$kCXUjmjvc5XMqQedpMTsOv+zyJEf5PhtGiUghW9jFyw", 4, 65536, 1},
	}

	var h *Hasher
	for _, v := range vectors {
		if err := h.Check(v.phc, "password"); err != nil {
			t.Errorf("Check(%q) = %v, want nil", v.phc, err)
		}
		if err := h.Check(v.phc, "Password"); !errors.Is(err, ErrMismatchedHashAndPassword) {
			t.Errorf("Check(%q, wrong) = %v, want ErrMismatchedHashAndPassword", v.phc, err)
		}
		gotT, gotM, gotP, err := h.Cost(v.phc)
		if err != nil {
			t.Errorf("Cost(%q) err = %v", v.phc, err)
			continue
		}
		if gotT != v.t || gotM != v.m || gotP != v.p {
			t.Errorf("Cost(%q) = (%d, %d, %d), want (%d, %d, %d)",
				v.phc, gotT, gotM, gotP, v.t, v.m, v.p)
		}
	}
}

func TestConstantTimeComparisonCases(t *testing.T) {
	h := &Hasher{Time: 1, MemoryKB: 64, Threads: 1}
	hash, err := h.NewHash("secret-password")
	if err != nil {
		t.Fatalf("NewHash() error = %v", err)
	}

	cases := []struct {
		name     string
		password string
		wantErr  error
	}{
		{"exact match", "secret-password", nil},
		{"one char different", "secret-passwort", ErrMismatchedHashAndPassword},
		{"empty password", "", ErrMismatchedHashAndPassword},
		{"prefix", "secret", ErrMismatchedHashAndPassword},
		{"longer", "secret-password-extra", ErrMismatchedHashAndPassword},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := h.Check(hash, tc.password)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Check() err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestHasherNeedsRehash(t *testing.T) {
	base := &Hasher{Time: 2, MemoryKB: 128, Threads: 2, SaltLen: 16, KeyLen: 32}
	hash, err := base.NewHash("pw")
	if err != nil {
		t.Fatalf("NewHash() error = %v", err)
	}

	tests := []struct {
		name   string
		hasher *Hasher
		hash   string
		want   bool
	}{
		{"matching config", base, hash, false},
		{"different time higher", &Hasher{Time: 3, MemoryKB: 128, Threads: 2, KeyLen: 32}, hash, true},
		{"different time lower", &Hasher{Time: 1, MemoryKB: 128, Threads: 2, KeyLen: 32}, hash, true},
		{"different memory", &Hasher{Time: 2, MemoryKB: 256, Threads: 2, KeyLen: 32}, hash, true},
		{"different threads", &Hasher{Time: 2, MemoryKB: 128, Threads: 1, KeyLen: 32}, hash, true},
		{"different keylen", &Hasher{Time: 2, MemoryKB: 128, Threads: 2, KeyLen: 48}, hash, true},
		{"require pepper on unpeppered", &Hasher{Time: 2, MemoryKB: 128, Threads: 2, KeyLen: 32, RequirePepper: true}, hash, true},
		{"pepper set on unpeppered", &Hasher{Time: 2, MemoryKB: 128, Threads: 2, KeyLen: 32, Pepper: &Pepper{ID: "k1", Key: make([]byte, 32)}}, hash, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.hasher.NeedsRehash(tc.hash)
			if err != nil {
				t.Fatalf("NeedsRehash() unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("NeedsRehash() = %v, want %v", got, tc.want)
			}
		})
	}

	pepperedHash := "$argon2id$v=19$m=128,t=2,p=2,pepper=k1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	pepperedTests := []struct {
		name   string
		hasher *Hasher
		want   bool
	}{
		{"matching pepper ID", &Hasher{Time: 2, MemoryKB: 128, Threads: 2, KeyLen: 32, Pepper: &Pepper{ID: "k1", Key: make([]byte, 32)}}, false},
		{"rotated pepper ID", &Hasher{Time: 2, MemoryKB: 128, Threads: 2, KeyLen: 32, Pepper: &Pepper{ID: "k2", Key: make([]byte, 32)}}, true},
		{"no pepper configured", &Hasher{Time: 2, MemoryKB: 128, Threads: 2, KeyLen: 32}, true},
	}
	for _, tc := range pepperedTests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.hasher.NeedsRehash(pepperedHash)
			if err != nil {
				t.Fatalf("NeedsRehash() unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("NeedsRehash() = %v, want %v", got, tc.want)
			}
		})
	}
}

// recordingReader records whether Read was called and succeeds with deterministic
// zero bytes. Since Go 1.24, crypto/rand.Read fatally crashes the process if
// rand.Reader returns an error, so returning len(p), nil lets the test record
// an unexpected Read call cleanly without crashing.
type recordingReader struct {
	called bool
}

func (r *recordingReader) Read(p []byte) (int, error) {
	r.called = true
	return len(p), nil
}

func TestNewHashErrorsAndValidationBeforeSalt(t *testing.T) {
	validKey := make([]byte, 32)
	tests := []struct {
		name    string
		hasher  *Hasher
		wantErr error
	}{
		{"negative MaxBcryptCost", &Hasher{Limits: Limits{MaxBcryptCost: -1}}, ErrInvalidParams},
		{"negative MaxHashLen", &Hasher{Limits: Limits{MaxHashLen: -1}}, ErrInvalidParams},
		{"RequirePepper without Pepper", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, RequirePepper: true}, ErrPepperRequired},
		{"invalid Pepper empty ID", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, Pepper: &Pepper{ID: "", Key: validKey}}, ErrInvalidParams},
		{"invalid Pepper bad char", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, Pepper: &Pepper{ID: "K1", Key: validKey}}, ErrInvalidParams},
		{"invalid Pepper ID too long", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, Pepper: &Pepper{ID: "12345678901234567", Key: validKey}}, ErrInvalidParams},
		{"invalid Pepper short key", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, Pepper: &Pepper{ID: "k1", Key: make([]byte, 16)}}, ErrInvalidParams},
		{"invalid Pepper previous bad ID", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, Pepper: &Pepper{ID: "k1", Key: validKey, Previous: map[string][]byte{"BAD": validKey}}}, ErrInvalidParams},
		{"invalid Pepper previous short key", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, Pepper: &Pepper{ID: "k1", Key: validKey, Previous: map[string][]byte{"k0": make([]byte, 8)}}}, ErrInvalidParams},
		{"valid Pepper stubbed in SF-316", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, Pepper: &Pepper{ID: "k1", Key: validKey}}, ErrInvalidParams},
		{"SaltLen below min", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, SaltLen: 7}, ErrInvalidParams},
		{"SaltLen above max", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, SaltLen: 65}, ErrInvalidParams},
		{"KeyLen below write min 16", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, KeyLen: 16}, ErrInvalidParams},
		{"KeyLen below write min 31", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, KeyLen: 31}, ErrInvalidParams},
		{"KeyLen above max", &Hasher{Time: 1, MemoryKB: 64, Threads: 1, KeyLen: 65}, ErrInvalidParams},
		{"Threads above default max", &Hasher{Time: 1, MemoryKB: 1024, Threads: 65}, ErrHashTooCostly},
		{"Time above default max", &Hasher{Time: 33, MemoryKB: 64, Threads: 1}, ErrHashTooCostly},
		{"MemoryKB below 8*Threads", &Hasher{Time: 1, MemoryKB: 31, Threads: 4}, ErrInvalidParams},
		{"MemoryKB above default max", &Hasher{Time: 1, MemoryKB: 2*1024*1024 + 1, Threads: 1}, ErrHashTooCostly},
		{"Time above custom limit", &Hasher{Time: 3, MemoryKB: 64, Threads: 1, Limits: Limits{MaxTime: 2}}, ErrHashTooCostly},
		{"Threads above custom limit", &Hasher{Time: 1, MemoryKB: 64, Threads: 4, Limits: Limits{MaxThreads: 2}}, ErrHashTooCostly},
		{"MemoryKB above custom limit", &Hasher{Time: 1, MemoryKB: 256, Threads: 1, Limits: Limits{MaxMemoryKB: 128}}, ErrHashTooCostly},
	}

	origReader := rand.Reader
	t.Cleanup(func() {
		rand.Reader = origReader
	})

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rr := &recordingReader{}
			rand.Reader = rr
			_, err := tc.hasher.NewHash("password")
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("NewHash() err = %v, want %v", err, tc.wantErr)
			}
			if rr.called {
				t.Errorf("rand.Reader was called before parameter validation failed")
			}
		})
	}

	// Custom MaxHashLen smaller than generated PHC string.
	rand.Reader = origReader
	_, err := (&Hasher{Time: 1, MemoryKB: 64, Threads: 1, Limits: Limits{MaxHashLen: 40}}).NewHash("password")
	if !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("NewHash(MaxHashLen: 40) err = %v, want ErrHashTooCostly", err)
	}

	// Valid boundary lengths on write: SaltLen 8..64, KeyLen 32..64.
	for _, tc := range []struct {
		saltLen uint32
		keyLen  uint32
	}{
		{8, 32},
		{64, 64},
	} {
		h := &Hasher{Time: 1, MemoryKB: 64, Threads: 1, SaltLen: tc.saltLen, KeyLen: tc.keyLen}
		out, err := h.NewHash("password")
		if err != nil {
			t.Fatalf("NewHash(salt=%d, key=%d) error = %v", tc.saltLen, tc.keyLen, err)
		}
		if err := h.Check(out, "password"); err != nil {
			t.Errorf("Check(salt=%d, key=%d) error = %v", tc.saltLen, tc.keyLen, err)
		}
	}
}

type readErrorCase struct {
	name    string
	hasher  *Hasher
	hash    string
	wantErr error
}

func readErrorCases() []readErrorCase {
	shortSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 7))
	longSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	validSalt := "c29tZXNhbHQ"
	shortKey := base64.RawStdEncoding.EncodeToString(make([]byte, 15))
	longKey := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	validKey := "CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	minKey16 := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	validKeyBcrypt := "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	valid2bBcrypt := "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	valid2yBcrypt := "$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

	return []readErrorCase{
		{"negative MaxBcryptCost", &Hasher{Limits: Limits{MaxBcryptCost: -1}}, "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validKey, ErrInvalidParams},
		{"negative MaxHashLen", &Hasher{Limits: Limits{MaxHashLen: -1}}, "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validKey, ErrInvalidParams},
		{"exceeds default MaxHashLen", nil, "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + strings.Repeat("A", 500), ErrHashTooCostly},
		{"exceeds custom MaxHashLen", &Hasher{Limits: Limits{MaxHashLen: 30}}, "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validKey, ErrHashTooCostly},
		{"empty string", nil, "", ErrInvalidHash},
		{"random garbage", nil, "dwiehduwehc8wh", ErrInvalidHash},
		{"argon2i unsupported", nil, "$argon2i$v=19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, ErrUnsupportedHash},
		{"argon2d unsupported", nil, "$argon2d$v=19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, ErrUnsupportedHash},
		{"other PHC prefix unsupported", nil, "$scrypt$ln=16384,r=8,p=1$" + validSalt + "$" + validKey, ErrUnsupportedHash},
		{"missing v= means v16", nil, "$argon2id$m=65536,t=2,p=1$" + validSalt + "$" + validKey, ErrIncompatibleVersion},
		{"wrong version 16", nil, "$argon2id$v=16$m=65536,t=2,p=1$" + validSalt + "$" + validKey, ErrIncompatibleVersion},
		{"wrong version 99", nil, "$argon2id$v=99$m=65536,t=2,p=1$" + validSalt + "$" + validKey, ErrIncompatibleVersion},
		{"non-numeric version", nil, "$argon2id$v=abc$m=65536,t=2,p=1$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"missing v= prefix", nil, "$argon2id$19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"leading zero in version", nil, "$argon2id$v=019$m=256,t=2,p=1$" + validSalt + "$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4", ErrInvalidHash},
		{"leading zero in m", nil, "$argon2id$v=19$m=0256,t=2,p=1$" + validSalt + "$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4", ErrInvalidHash},
		{"leading zero in t", nil, "$argon2id$v=19$m=256,t=02,p=1$" + validSalt + "$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4", ErrInvalidHash},
		{"leading zero in p", nil, "$argon2id$v=19$m=256,t=2,p=01$" + validSalt + "$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4", ErrInvalidHash},
		{"leading zeros in all numbers", nil, "$argon2id$v=019$m=0256,t=02,p=01$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4", ErrInvalidHash},
		{"too few segments", nil, "$argon2id$v=19$m=65536,t=2,p=1$" + validSalt, ErrInvalidHash},
		{"too many segments", nil, "$argon2id$v=19$m=65536,t=2,p=1$" + validSalt + "$" + validKey + "$extra", ErrInvalidHash},
		{"keyid param unsupported", nil, "$argon2id$v=19$m=65536,t=2,p=1,keyid=abc$" + validSalt + "$" + validKey, ErrUnsupportedHash},
		{"data param unsupported", nil, "$argon2id$v=19$m=65536,t=2,p=1,data=abc$" + validSalt + "$" + validKey, ErrUnsupportedHash},
		{"param wrong order", nil, "$argon2id$v=19$t=2,m=65536,p=1$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"extra unknown param", nil, "$argon2id$v=19$m=65536,t=2,p=1,foo=bar$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"empty pepper param", nil, "$argon2id$v=19$m=65536,t=2,p=1,pepper=$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"invalid pepper ID null and punctuation", nil, "$argon2id$v=19$m=65536,t=2,p=1,pepper=K\x00!$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"invalid pepper ID too long", nil, "$argon2id$v=19$m=65536,t=2,p=1,pepper=12345678901234567$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"t=0 invalid", nil, "$argon2id$v=19$m=64,t=0,p=1$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"p=0 invalid", nil, "$argon2id$v=19$m=64,t=1,p=0$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"p=256 overflows uint8", nil, "$argon2id$v=19$m=65536,t=1,p=256$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"m below 8*p", nil, "$argon2id$v=19$m=15,t=1,p=2$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"negative m", nil, "$argon2id$v=19$m=-1,t=1,p=1$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"non-numeric t", nil, "$argon2id$v=19$m=64,t=abc,p=1$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"m above limit", nil, "$argon2id$v=19$m=2097153,t=1,p=1$" + validSalt + "$" + validKey, ErrHashTooCostly},
		{"t above limit", nil, "$argon2id$v=19$m=64,t=33,p=1$" + validSalt + "$" + validKey, ErrHashTooCostly},
		{"p above limit", nil, "$argon2id$v=19$m=1024,t=1,p=65$" + validSalt + "$" + validKey, ErrHashTooCostly},
		{"empty salt", nil, "$argon2id$v=19$m=64,t=1,p=1$$" + validKey, ErrInvalidHash},
		{"short salt", nil, "$argon2id$v=19$m=64,t=1,p=1$" + shortSalt + "$" + validKey, ErrInvalidHash},
		{"oversized salt", nil, "$argon2id$v=19$m=64,t=1,p=1$" + longSalt + "$" + validKey, ErrInvalidHash},
		{"padded salt", nil, "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ=$" + validKey, ErrInvalidHash},
		{"salt with LF", nil, "$argon2id$v=19$m=256,t=2,p=1$c29tZXN\nhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4", ErrInvalidHash},
		{"salt with CR", nil, "$argon2id$v=19$m=256,t=2,p=1$c29tZXN\rhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4", ErrInvalidHash},
		{"bad base64 salt", nil, "$argon2id$v=19$m=64,t=1,p=1$***bad***$" + validKey, ErrInvalidHash},
		{"empty hash", nil, "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$", ErrInvalidHash},
		{"short hash", nil, "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + shortKey, ErrInvalidHash},
		{"oversized hash", nil, "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + longKey, ErrInvalidHash},
		{"padded hash", nil, "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + minKey16 + "==", ErrInvalidHash},
		{"hash ending in CRLF", nil, "$argon2id$v=19$m=256,t=2,p=1$" + validSalt + "$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4\r\n", ErrInvalidHash},
		{"hash with LF", nil, "$argon2id$v=19$m=256,t=2,p=1$" + validSalt + "$nf65EOgLrQMR/uIPnA4rE\nsF5h7TKyQwu9U1bMCHGi/4", ErrInvalidHash},
		{"bad base64 hash", nil, "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$***bad***", ErrInvalidHash},
		{"bcrypt 2a rejected by default", nil, validKeyBcrypt, ErrUnsupportedHash},
		{"bcrypt 2b rejected by default", nil, valid2bBcrypt, ErrUnsupportedHash},
		{"bcrypt 2y rejected by default", nil, valid2yBcrypt, ErrUnsupportedHash},
		{"bcrypt 2a stubbed when AcceptBcrypt", &Hasher{AcceptBcrypt: true}, validKeyBcrypt, ErrUnsupportedHash},
	}
}

func TestReadMethodsErrorPaths(t *testing.T) {
	validSalt := "c29tZXNhbHQ"
	validKey := "CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"

	for _, tc := range readErrorCases() {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.hasher.Check(tc.hash, "password"); !errors.Is(err, tc.wantErr) {
				t.Errorf("Check() err = %v, want %v", err, tc.wantErr)
			}
			if _, err := tc.hasher.NeedsRehash(tc.hash); !errors.Is(err, tc.wantErr) {
				t.Errorf("NeedsRehash() err = %v, want %v", err, tc.wantErr)
			}
			if _, _, _, err := tc.hasher.Cost(tc.hash); !errors.Is(err, tc.wantErr) {
				t.Errorf("Cost() err = %v, want %v", err, tc.wantErr)
			}
		})
	}

	// Pepper Check-specific error paths (Cost still parses parameters).
	pepHash := "$argon2id$v=19$m=64,t=1,p=1,pepper=k1$" + validSalt + "$" + validKey
	if err := (&Hasher{}).Check(pepHash, "password"); !errors.Is(err, ErrUnknownPepper) {
		t.Errorf("Check(peppered, no Pepper) err = %v, want ErrUnknownPepper", err)
	}
	if err := (&Hasher{Pepper: &Pepper{ID: "k1", Key: make([]byte, 32)}}).Check(pepHash, "password"); !errors.Is(err, ErrUnknownPepper) {
		t.Errorf("Check(peppered, stubbed) err = %v, want ErrUnknownPepper", err)
	}
	if tm, mem, thr, err := (&Hasher{}).Cost(pepHash); err != nil || tm != 1 || mem != 64 || thr != 1 {
		t.Errorf("Cost(peppered) = (%d, %d, %d, %v), want (1, 64, 1, nil)", tm, mem, thr, err)
	}

	unpeppered := "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4"
	if err := (&Hasher{RequirePepper: true}).Check(unpeppered, "password"); !errors.Is(err, ErrPepperRequired) {
		t.Errorf("Check(unpeppered, RequirePepper) err = %v, want ErrPepperRequired", err)
	}
	if err := (&Hasher{Pepper: &Pepper{ID: "k1", Key: make([]byte, 32)}}).Check(unpeppered, "password"); err != nil {
		t.Errorf("Check(unpeppered, Pepper set, RequirePepper false) err = %v, want nil", err)
	}
}

func TestReadAllows16ByteKeyLen(t *testing.T) {
	// A 16-byte key is accepted on read (even though the write minimum is 32).
	key16 := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	phc16 := "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$" + key16

	h := &Hasher{Time: 1, MemoryKB: 64, Threads: 1}
	tm, mem, thr, err := h.Cost(phc16)
	if err != nil {
		t.Fatalf("Cost(16-byte key) error = %v", err)
	}
	if tm != 1 || mem != 64 || thr != 1 {
		t.Errorf("Cost() = (%d, %d, %d), want (1, 64, 1)", tm, mem, thr)
	}
	rehash, err := h.NeedsRehash(phc16)
	if err != nil {
		t.Fatalf("NeedsRehash(16-byte key) error = %v", err)
	}
	if !rehash {
		t.Errorf("NeedsRehash(16-byte key with default KeyLen 32) = false, want true")
	}
}

func TestHasherConcurrentUse(t *testing.T) {
	h := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		SaltLen:  16,
		KeyLen:   32,
	}
	seedHash, err := h.NewHash("shared-secret")
	if err != nil {
		t.Fatalf("NewHash() error = %v", err)
	}

	const goroutines = 8
	const iterations = 5

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				pw := "pw-" + string(rune('a'+id))
				got, err := h.NewHash(pw)
				if err != nil {
					t.Errorf("goroutine %d NewHash error: %v", id, err)
					return
				}
				if err := h.Check(got, pw); err != nil {
					t.Errorf("goroutine %d Check(own) error: %v", id, err)
					return
				}
				if err := h.Check(seedHash, "shared-secret"); err != nil {
					t.Errorf("goroutine %d Check(seed) error: %v", id, err)
					return
				}
				if err := h.Check(seedHash, "wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
					t.Errorf("goroutine %d Check(wrong) = %v, want ErrMismatchedHashAndPassword", id, err)
					return
				}
				rehash, err := h.NeedsRehash(seedHash)
				if err != nil || rehash {
					t.Errorf("goroutine %d NeedsRehash = (%v, %v), want (false, nil)", id, rehash, err)
					return
				}
				tm, mem, thr, err := h.Cost(seedHash)
				if err != nil || tm != 1 || mem != 64 || thr != 1 {
					t.Errorf("goroutine %d Cost = (%d, %d, %d, %v), want (1, 64, 1, nil)", id, tm, mem, thr, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzCheck(f *testing.F) {
	for _, tc := range readErrorCases() {
		f.Add(tc.hash, "password")
	}
	validSeeds := []string{
		"$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4",
		"$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc",
		"$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc",
		"$argon2id$v=19$m=64,t=1,p=1,pepper=k1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc",
	}
	for _, seed := range validSeeds {
		f.Add(seed, "password")
	}

	lim := Limits{MaxMemoryKB: 1024, MaxTime: 2, MaxThreads: 4}
	h := &Hasher{Limits: lim}
	hBcrypt := &Hasher{AcceptBcrypt: true, Limits: lim}

	f.Fuzz(func(t *testing.T, hash, password string) {
		_ = h.Check(hash, password)
		_, _ = h.NeedsRehash(hash)

		tm, mem, thr, err := h.Cost(hash)
		if err == nil {
			if len(hash) > defaultMaxHashLen {
				t.Fatalf("Cost() accepted hash of length %d > %d", len(hash), defaultMaxHashLen)
			}
			if tm < 1 || tm > lim.MaxTime {
				t.Fatalf("Cost() time = %d out of [1, %d]", tm, lim.MaxTime)
			}
			if thr < 1 || thr > lim.MaxThreads {
				t.Fatalf("Cost() threads = %d out of [1, %d]", thr, lim.MaxThreads)
			}
			if uint64(mem) < 8*uint64(thr) || mem > lim.MaxMemoryKB {
				t.Fatalf("Cost() memory = %d out of [%d, %d]", mem, 8*uint64(thr), lim.MaxMemoryKB)
			}
		}

		_ = hBcrypt.Check(hash, password)
		_, _ = hBcrypt.NeedsRehash(hash)
		_, _, _, _ = hBcrypt.Cost(hash)
	})
}
