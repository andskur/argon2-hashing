package argon2

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type referenceVector struct {
	name     string
	password string
	hash     string
	time     uint32
	memoryKB uint32
	threads  uint8
}

// referenceVectors returns the six Argon2id v=19 (32-byte tag) reference
// vectors from SF-322. All six match github.com/P-H-C/phc-winner-argon2
// src/test.c (lines 233-256, hashtest with password "password" and salt
// "somesalt" = c29tZXNhbHQ).
func referenceVectors() []referenceVector {
	return []referenceVector{
		{
			name:     "test.c vector 1 (t=2, m=65536, p=1)",
			password: "password",
			hash:     "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc",
			time:     2,
			memoryKB: 65536,
			threads:  1,
		},
		{
			name:     "test.c vector 2 (t=2, m=262144, p=1)",
			password: "password",
			hash:     "$argon2id$v=19$m=262144,t=2,p=1$c29tZXNhbHQ$eP4eyR+zqlZX1y5xCFTkw9m5GYx0L5YWwvCFvtlbLow",
			time:     2,
			memoryKB: 262144,
			threads:  1,
		},
		{
			name:     "test.c vector 3 (t=2, m=256, p=1)",
			password: "password",
			hash:     "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4",
			time:     2,
			memoryKB: 256,
			threads:  1,
		},
		{
			name:     "test.c vector 4 (t=2, m=256, p=2)",
			password: "password",
			hash:     "$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc",
			time:     2,
			memoryKB: 256,
			threads:  2,
		},
		{
			name:     "test.c vector 5 (t=1, m=65536, p=1)",
			password: "password",
			hash:     "$argon2id$v=19$m=65536,t=1,p=1$c29tZXNhbHQ$9qWtwbpyPd3vm1rB1GThgPzZ3/ydHL92zKL+15XZypg",
			time:     1,
			memoryKB: 65536,
			threads:  1,
		},
		{
			name:     "test.c vector 6 (t=4, m=65536, p=1)",
			password: "password",
			hash:     "$argon2id$v=19$m=65536,t=4,p=1$c29tZXNhbHQ$kCXUjmjvc5XMqQedpMTsOv+zyJEf5PhtGiUghW9jFyw",
			time:     4,
			memoryKB: 65536,
			threads:  1,
		},
	}
}

func TestPHCReferenceVectors(t *testing.T) {
	// Include the two remaining Argon2id v=19 vectors from phc-winner-argon2
	// src/test.c (lines 257-264) in addition to the six SF-322 vectors.
	vectors := append(referenceVectors(),
		referenceVector{
			name:     "test.c vector 7 (differentpassword, somesalt)",
			password: "differentpassword",
			hash:     "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$C4TWUs9rDEvq7w3+J4umqA32aWKB1+DSiRuBfYxFj94",
			time:     2,
			memoryKB: 65536,
			threads:  1,
		},
		referenceVector{
			name:     "test.c vector 8 (password, diffsalt)",
			password: "password",
			hash:     "$argon2id$v=19$m=65536,t=2,p=1$ZGlmZnNhbHQ$vfMrBczELrFdWP0ZsfhWsRPaHppYdP3MVEMIVlqoFBw",
			time:     2,
			memoryKB: 65536,
			threads:  1,
		},
	)

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			if err := Check(tc.hash, tc.password); err != nil {
				t.Errorf("Check(match) error = %v, want nil", err)
			}
			if err := Check(tc.hash, tc.password+"x"); !errors.Is(err, ErrMismatchedHashAndPassword) {
				t.Errorf("Check(mismatch) error = %v, want ErrMismatchedHashAndPassword", err)
			}

			tm, mem, thr, err := Cost(tc.hash)
			if err != nil {
				t.Fatalf("Cost() error = %v", err)
			}
			if tm != tc.time || mem != tc.memoryKB || thr != tc.threads {
				t.Errorf("Cost() = (%d, %d, %d), want (%d, %d, %d)",
					tm, mem, thr, tc.time, tc.memoryKB, tc.threads)
			}
		})
	}
}

type interopFixture struct {
	Name        string `json:"name"`
	Source      string `json:"source"`
	ToolVersion string `json:"tool_version"`
	Password    string `json:"password"`
	Hash        string `json:"hash"`
	Time        uint32 `json:"time"`
	MemoryKB    uint32 `json:"memory_kb"`
	Threads     uint8  `json:"threads"`
}

type interopFile struct {
	Sources  map[string]string `json:"sources"`
	Fixtures []interopFixture  `json:"fixtures"`
}

func loadInteropFixtures(tb testing.TB) []interopFixture {
	tb.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "interop.json"))
	if err != nil {
		tb.Fatalf("ReadFile(testdata/interop.json) error = %v", err)
	}
	var f interopFile
	if err := json.Unmarshal(data, &f); err != nil {
		tb.Fatalf("Unmarshal(testdata/interop.json) error = %v", err)
	}
	if len(f.Fixtures) == 0 {
		tb.Fatal("testdata/interop.json contains no fixtures")
	}
	return f.Fixtures
}

func TestInteropFixtures(t *testing.T) {
	fixtures := loadInteropFixtures(t)
	seenSources := make(map[string]bool)

	for _, fx := range fixtures {
		seenSources[fx.Source] = true
		t.Run(fx.nameOrSource(), func(t *testing.T) {
			if fx.ToolVersion == "" {
				t.Fatal("fixture missing tool_version")
			}
			if err := Check(fx.Hash, fx.Password); err != nil {
				t.Errorf("Check(match, %s) error = %v, want nil", fx.ToolVersion, err)
			}
			if err := Check(fx.Hash, fx.Password+"wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
				t.Errorf("Check(mismatch, %s) error = %v, want ErrMismatchedHashAndPassword", fx.ToolVersion, err)
			}

			tm, mem, thr, err := Cost(fx.Hash)
			if err != nil {
				t.Fatalf("Cost(%s) error = %v", fx.ToolVersion, err)
			}
			if tm != fx.Time || mem != fx.MemoryKB || thr != fx.Threads {
				t.Errorf("Cost(%s) = (%d, %d, %d), want (%d, %d, %d)",
					fx.ToolVersion, tm, mem, thr, fx.Time, fx.MemoryKB, fx.Threads)
			}

			h := &Hasher{Time: fx.Time, MemoryKB: fx.MemoryKB, Threads: fx.Threads}
			rehash, err := h.NeedsRehash(fx.Hash)
			if err != nil {
				t.Fatalf("NeedsRehash(%s) error = %v", fx.ToolVersion, err)
			}
			if rehash {
				t.Errorf("NeedsRehash(%s) = true, want false for matching parameters", fx.ToolVersion)
			}
		})
	}

	for _, req := range []string{"argon2-cffi", "libsodium-pynacl", "libsodium-upstream", "php"} {
		if !seenSources[req] {
			t.Errorf("missing interop fixture source %q", req)
		}
	}
}

func (f interopFixture) nameOrSource() string {
	if f.Name != "" {
		return f.Name
	}
	return f.Source
}

type legacyV013Fixture struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	Hash     string `json:"hash"`
	Time     uint32 `json:"time"`
	MemoryKB uint32 `json:"memory_kb"`
	Threads  uint8  `json:"threads"`
	SaltLen  uint32 `json:"salt_len"`
	KeyLen   uint32 `json:"key_len"`
}

type legacyV013File struct {
	ToolVersion string              `json:"tool_version"`
	Fixtures    []legacyV013Fixture `json:"fixtures"`
}

func loadLegacyV013Fixtures(tb testing.TB) []legacyV013Fixture {
	tb.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "legacy_v013.json"))
	if err != nil {
		tb.Fatalf("ReadFile(testdata/legacy_v013.json) error = %v", err)
	}
	var f legacyV013File
	if err := json.Unmarshal(data, &f); err != nil {
		tb.Fatalf("Unmarshal(testdata/legacy_v013.json) error = %v", err)
	}
	if len(f.Fixtures) == 0 {
		tb.Fatal("testdata/legacy_v013.json contains no fixtures")
	}
	return f.Fixtures
}

func TestLegacyV013Fixtures(t *testing.T) {
	fixtures := loadLegacyV013Fixtures(t)

	for _, fx := range fixtures {
		t.Run(fx.Name, func(t *testing.T) {
			if err := Check(fx.Hash, fx.Password); err != nil {
				t.Errorf("Check(match) error = %v, want nil", err)
			}
			if err := Check(fx.Hash, fx.Password+"wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
				t.Errorf("Check(mismatch) error = %v, want ErrMismatchedHashAndPassword", err)
			}

			if err := CompareHashAndPassword([]byte(fx.Hash), []byte(fx.Password)); err != nil {
				t.Errorf("CompareHashAndPassword(match) error = %v, want nil", err)
			}
			if err := CompareHashAndPassword([]byte(fx.Hash), []byte(fx.Password+"wrong")); !errors.Is(err, ErrMismatchedHashAndPassword) {
				t.Errorf("CompareHashAndPassword(mismatch) error = %v, want ErrMismatchedHashAndPassword", err)
			}

			tm, mem, thr, err := Cost(fx.Hash)
			if err != nil {
				t.Fatalf("Cost() error = %v", err)
			}
			if tm != fx.Time || mem != fx.MemoryKB || thr != fx.Threads {
				t.Errorf("Cost() = (%d, %d, %d), want (%d, %d, %d)",
					tm, mem, thr, fx.Time, fx.MemoryKB, fx.Threads)
			}

			rehash, err := NeedsRehash(fx.Hash, fx.Time, max(fx.MemoryKB, minMemoryKB))
			if err != nil {
				t.Fatalf("NeedsRehash(pkg) error = %v", err)
			}
			if !rehash {
				t.Errorf("NeedsRehash(pkg) = false, want true for legacy v0.1.3 hash")
			}

			// Even when Hasher cost, threads, and key length match the legacy hash
			// verbatim, NeedsRehash must still return true to trigger PHC migration.
			matching := &Hasher{
				Time:     fx.Time,
				MemoryKB: fx.MemoryKB,
				Threads:  fx.Threads,
				KeyLen:   fx.KeyLen,
			}
			rehash, err = matching.NeedsRehash(fx.Hash)
			if err != nil {
				t.Fatalf("Hasher.NeedsRehash() error = %v", err)
			}
			if !rehash {
				t.Errorf("Hasher.NeedsRehash() = false, want true for legacy v0.1.3 hash")
			}
		})
	}
}
