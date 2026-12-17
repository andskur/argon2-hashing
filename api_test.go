package argon2

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestPackageNewHashRoundTrip(t *testing.T) {
	hash, err := NewHash("correct horse battery staple", RecommendedTime, RecommendedMemory)
	if err != nil {
		t.Fatalf("NewHash() unexpected error: %v", err)
	}

	wantPrefix := "$argon2id$v=19$m=65536,t=3,p=4$"
	if !strings.HasPrefix(hash, wantPrefix) {
		t.Fatalf("NewHash() = %q, want prefix %q", hash, wantPrefix)
	}

	parts := strings.Split(hash, "$")
	if len(parts) != 6 {
		t.Fatalf("NewHash() = %q, got %d segments, want 6", hash, len(parts))
	}
	if strings.Contains(parts[4], "=") || strings.Contains(parts[5], "=") {
		t.Fatalf("NewHash() = %q, salt or key contains base64 padding", hash)
	}

	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil {
		t.Fatalf("DecodeString(salt) error = %v", err)
	}
	if len(salt) != 16 {
		t.Errorf("salt length = %d, want 16", len(salt))
	}

	key, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil {
		t.Fatalf("DecodeString(key) error = %v", err)
	}
	if len(key) != 32 {
		t.Errorf("key length = %d, want 32", len(key))
	}

	if err := Check(hash, "correct horse battery staple"); err != nil {
		t.Errorf("Check(valid) = %v, want nil", err)
	}
	if err := Check(hash, "wrong password"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("Check(wrong) = %v, want ErrMismatchedHashAndPassword", err)
	}

	tm, mem, thr, err := Cost(hash)
	if err != nil {
		t.Fatalf("Cost() unexpected error: %v", err)
	}
	if tm != RecommendedTime || mem != RecommendedMemory || thr != RecommendedThreads {
		t.Errorf("Cost() = (%d, %d, %d), want (%d, %d, %d)",
			tm, mem, thr, RecommendedTime, RecommendedMemory, RecommendedThreads)
	}

	rehash, err := NeedsRehash(hash, RecommendedTime, RecommendedMemory)
	if err != nil {
		t.Fatalf("NeedsRehash() unexpected error: %v", err)
	}
	if rehash {
		t.Errorf("NeedsRehash() = true, want false")
	}
}

func TestPackageCostValidation(t *testing.T) {
	validHash, err := NewHash("pw", 1, 32)
	if err != nil {
		t.Fatalf("NewHash(1, 32) unexpected error: %v", err)
	}
	if err := Check(validHash, "pw"); err != nil {
		t.Fatalf("Check(validHash) error = %v", err)
	}
	if rehash, err := NeedsRehash(validHash, 1, 32); err != nil || rehash {
		t.Fatalf("NeedsRehash(validHash, 1, 32) = (%v, %v), want (false, nil)", rehash, err)
	}

	invalidCases := []struct {
		name     string
		time     uint32
		memoryKB uint32
		wantErr  error
	}{
		{"zero time", 0, RecommendedMemory, ErrInvalidParams},
		{"zero memory", RecommendedTime, 0, ErrInvalidParams},
		{"both zero", 0, 0, ErrInvalidParams},
		{"memory below 8*RecommendedThreads", 1, 8*uint32(RecommendedThreads) - 1, ErrInvalidParams},
		{"time above default max", defaultMaxTime + 1, 32, ErrHashTooCostly},
		{"memory above default max", 1, defaultMaxMemoryKB + 1, ErrHashTooCostly},
	}

	origReader := rand.Reader
	t.Cleanup(func() {
		rand.Reader = origReader
	})

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			rr := &recordingReader{}
			rand.Reader = rr

			if _, err := NewHash("password", tc.time, tc.memoryKB); !errors.Is(err, tc.wantErr) {
				t.Errorf("NewHash(%d, %d) err = %v, want %v", tc.time, tc.memoryKB, err, tc.wantErr)
			}
			if rr.called {
				t.Errorf("rand.Reader was called before NewHash parameter validation failed")
			}
			if _, err := NeedsRehash(validHash, tc.time, tc.memoryKB); !errors.Is(err, tc.wantErr) {
				t.Errorf("NeedsRehash(%d, %d) err = %v, want %v", tc.time, tc.memoryKB, err, tc.wantErr)
			}
		})
	}
}

func TestPackageCheckAndCost(t *testing.T) {
	// Legacy v0.1 hash verifies via Check and reports parameters via Cost.
	legacyHash := "argon2id$19$65536$3$2$6pAg+fVI2vB9uenAuOTK0A$VPg50e+vxRnvQ8dIFSg1HFNYHYcxEW+Dx47O6vipImU"
	if err := Check(legacyHash, "qwerty123"); err != nil {
		t.Errorf("Check(legacy) = %v, want nil", err)
	}
	if err := Check(legacyHash, "wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("Check(legacy, wrong) = %v, want ErrMismatchedHashAndPassword", err)
	}
	tm, mem, thr, err := Cost(legacyHash)
	if err != nil {
		t.Fatalf("Cost(legacy) error = %v", err)
	}
	if tm != 3 || mem != 65536 || thr != 2 {
		t.Errorf("Cost(legacy) = (%d, %d, %d), want (3, 65536, 2)", tm, mem, thr)
	}

	// PHC reference vector verifies via Check and reports parameters via Cost.
	phcHash := "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	if err := Check(phcHash, "password"); err != nil {
		t.Errorf("Check(phc) = %v, want nil", err)
	}
	if err := Check(phcHash, "wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("Check(phc, wrong) = %v, want ErrMismatchedHashAndPassword", err)
	}
	tm, mem, thr, err = Cost(phcHash)
	if err != nil {
		t.Fatalf("Cost(phc) error = %v", err)
	}
	if tm != 2 || mem != 65536 || thr != 1 {
		t.Errorf("Cost(phc) = (%d, %d, %d), want (2, 65536, 1)", tm, mem, thr)
	}

	for _, tc := range readErrorCases() {
		// Skip cases configured with custom Hasher limits or AcceptBcrypt=true;
		// package-level functions always use default limits and reject bcrypt.
		if tc.hasher != nil {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			if err := Check(tc.hash, "password"); !errors.Is(err, tc.wantErr) {
				t.Errorf("Check() err = %v, want %v", err, tc.wantErr)
			}
			if _, _, _, err := Cost(tc.hash); !errors.Is(err, tc.wantErr) {
				t.Errorf("Cost() err = %v, want %v", err, tc.wantErr)
			}
			if _, err := NeedsRehash(tc.hash, RecommendedTime, RecommendedMemory); !errors.Is(err, tc.wantErr) {
				t.Errorf("NeedsRehash() err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestPackageNeedsRehash(t *testing.T) {
	baseHash, err := NewHash("pw", 2, 128)
	if err != nil {
		t.Fatalf("NewHash() error = %v", err)
	}

	key16 := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	key48 := base64.RawStdEncoding.EncodeToString(make([]byte, 48))

	cases := []struct {
		name     string
		hash     string
		time     uint32
		memoryKB uint32
		want     bool
	}{
		{"matching params", baseHash, 2, 128, false},
		{"higher time", baseHash, 3, 128, true},
		{"lower time", baseHash, 1, 128, true},
		{"higher memory", baseHash, 2, 256, true},
		{"lower memory", baseHash, 2, 64, true},
		{"legacy v0.1 even with matching t/m", "argon2id$19$65536$3$2$6pAg+fVI2vB9uenAuOTK0A$VPg50e+vxRnvQ8dIFSg1HFNYHYcxEW+Dx47O6vipImU", 3, 65536, true},
		{"threads != RecommendedThreads (p=1)", "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4", 2, 256, true},
		{"threads != RecommendedThreads (p=2)", "$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc", 2, 256, true},
		{"16-byte key != 32", "$argon2id$v=19$m=128,t=2,p=4$c29tZXNhbHQ$" + key16, 2, 128, true},
		{"48-byte key != 32", "$argon2id$v=19$m=128,t=2,p=4$c29tZXNhbHQ$" + key48, 2, 128, true},
		{"peppered hash", "$argon2id$v=19$m=128,t=2,p=4,pepper=k1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", 2, 128, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NeedsRehash(tc.hash, tc.time, tc.memoryKB)
			if err != nil {
				t.Fatalf("NeedsRehash() unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("NeedsRehash() = %v, want %v", got, tc.want)
			}
		})
	}

	unsupported := []struct {
		name string
		hash string
	}{
		{"argon2i", "$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"},
		{"argon2d", "$argon2d$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"},
		{"bcrypt 2a", "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"},
		{"bcrypt 2b", "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"},
		{"bcrypt 2y", "$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"},
		{"unknown prefix", "$scrypt$ln=16384,r=8,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"},
		{"keyid param", "$argon2id$v=19$m=65536,t=2,p=4,keyid=abc$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"},
		{"data param", "$argon2id$v=19$m=65536,t=2,p=4,data=abc$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"},
	}
	for _, tc := range unsupported {
		t.Run("unsupported "+tc.name, func(t *testing.T) {
			if _, err := NeedsRehash(tc.hash, RecommendedTime, RecommendedMemory); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("NeedsRehash(%s) err = %v, want ErrUnsupportedHash", tc.name, err)
			}
		})
	}
}

func TestPackageDefaultLimitsMutationResistance(t *testing.T) {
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

	overTimeHash := "$argon2id$v=19$m=64,t=33,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	if err := Check(overTimeHash, "password"); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("Check(overTimeHash) err = %v, want ErrHashTooCostly", err)
	}
	if _, _, _, err := Cost(overTimeHash); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("Cost(overTimeHash) err = %v, want ErrHashTooCostly", err)
	}
	if _, err := NeedsRehash(overTimeHash, RecommendedTime, RecommendedMemory); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("NeedsRehash(overTimeHash) err = %v, want ErrHashTooCostly", err)
	}
	if _, err := NewHash("password", defaultMaxTime+1, 32); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("NewHash(overTime) err = %v, want ErrHashTooCostly", err)
	}
}
