package argon2

import (
	"errors"
	"strings"
	"testing"
)

func FuzzCheck(f *testing.F) {
	for _, tc := range malformedTableCases() {
		f.Add(tc.hash, "password")
	}
	for _, tc := range readErrorCases() {
		f.Add(tc.hash, "password")
	}
	for _, tc := range phcMalformedCases() {
		f.Add(tc.hash, "password")
	}
	for _, tc := range legacyMalformedCases() {
		f.Add(tc.hash, "password")
	}
	for _, rv := range referenceVectors() {
		f.Add(rv.hash, rv.password)
	}
	for _, fx := range loadInteropFixtures(f) {
		f.Add(fx.Hash, fx.Password)
	}
	for _, fx := range loadLegacyV013Fixtures(f) {
		f.Add(fx.Hash, fx.Password)
	}

	extraSeeds := []struct {
		hash     string
		password string
	}{
		{"$argon2id$v=19$m=64,t=1,p=1,pepper=k1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "password"},
		{"$argon2id$v=19$m=64,t=1,p=1,pepper=prod-2026-01$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "password"},
		{"argon2id$19$65536$3$2$6pAg+fVI2vB9uenAuOTK0A$VPg50e+vxRnvQ8dIFSg1HFNYHYcxEW+Dx47O6vipImU", "qwerty123"},
		{"argon2id$19$65536$3$2$y9Mjl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTrq20pFW/Fck", "password"},
		{"$2a$04$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", "password"},
		{"$2b$04$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", "password"},
		{"$2y$04$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", "password"},
		{"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", "password"},
		{"$2a$31$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", "password"},
		// Valid 48-byte (max write) and 49-byte (accepted on read) salt PHC hashes.
		{"$argon2id$v=19$m=64,t=1,p=1$AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "password"},
		{"$argon2id$v=19$m=64,t=1,p=1$AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "password"},
	}
	for _, s := range extraSeeds {
		f.Add(s.hash, s.password)
	}

	lim := Limits{MaxMemoryKB: 1024, MaxTime: 2, MaxThreads: 4}
	h := &Hasher{Limits: lim, AcceptBcrypt: true}
	hPepper := &Hasher{
		Limits:       lim,
		AcceptBcrypt: true,
		Pepper:       &Pepper{ID: "k1", Key: make([]byte, 32)},
	}

	f.Fuzz(func(t *testing.T, hash, password string) {
		_ = h.Check(hash, password)
		_ = hPepper.Check(hash, password)
		_, _ = h.NeedsRehash(hash)

		tm, mem, thr, err := h.Cost(hash)
		if err == nil {
			if len(hash) > defaultMaxHashLen {
				t.Fatalf("Hasher.Cost() accepted hash of length %d > %d", len(hash), defaultMaxHashLen)
			}
			if tm < 1 || tm > lim.MaxTime {
				t.Fatalf("Hasher.Cost() time = %d out of [1, %d]", tm, lim.MaxTime)
			}
			if thr < 1 || thr > lim.MaxThreads {
				t.Fatalf("Hasher.Cost() threads = %d out of [1, %d]", thr, lim.MaxThreads)
			}
			if uint64(mem) < 8*uint64(thr) || mem > lim.MaxMemoryKB {
				t.Fatalf("Hasher.Cost() memory = %d out of [%d, %d]", mem, 8*uint64(thr), lim.MaxMemoryKB)
			}
		}

		_, _ = NeedsRehash(hash, RecommendedTime, RecommendedMemory)
		tmDef, memDef, thrDef, errDef := Cost(hash)
		if errDef == nil {
			if len(hash) > defaultMaxHashLen {
				t.Fatalf("Cost() accepted hash of length %d > %d", len(hash), defaultMaxHashLen)
			}
			if tmDef < 1 || tmDef > defaultMaxTime {
				t.Fatalf("Cost() time = %d out of [1, %d]", tmDef, defaultMaxTime)
			}
			if thrDef < 1 || thrDef > defaultMaxThreads {
				t.Fatalf("Cost() threads = %d out of [1, %d]", thrDef, defaultMaxThreads)
			}
			if uint64(memDef) < 8*uint64(thrDef) || memDef > defaultMaxMemoryKB {
				t.Fatalf("Cost() memory = %d out of [%d, %d]", memDef, 8*uint64(thrDef), defaultMaxMemoryKB)
			}
		}
	})
}

func FuzzRoundTrip(f *testing.F) {
	f.Add("", uint8(16), uint8(32))
	f.Add("password", uint8(16), uint8(32))
	f.Add("correct horse battery staple", uint8(8), uint8(32))
	f.Add("p@ssw0rd!#$%^&*()", uint8(24), uint8(48))
	f.Add("pässwörd-🔑-日本語", uint8(32), uint8(64))
	f.Add(strings.Repeat("a1B2c3D4e5", 10), uint8(64), uint8(64))
	f.Add("pw\x00with\x00nulls", uint8(16), uint8(32))
	// saltSeed 40 -> 48 bytes (max write), 41 -> 49 bytes (ErrInvalidParams).
	f.Add("salt-48-seed", uint8(48-minSaltLen), uint8(32))
	f.Add("salt-49-seed", uint8(49-minSaltLen), uint8(32))

	f.Fuzz(func(t *testing.T, password string, saltSeed, keySeed uint8) {
		saltLen := minSaltLen + uint32(saltSeed)%(maxSaltLenWrite-minSaltLen+2)
		keyLen := minKeyLenWrite + uint32(keySeed)%(maxKeyLen-minKeyLenWrite+1)

		h := &Hasher{
			Time:     1,
			MemoryKB: 64,
			Threads:  1,
			SaltLen:  saltLen,
			KeyLen:   keyLen,
		}

		hash, err := h.NewHash(password)
		if saltLen > maxSaltLenWrite {
			if !errors.Is(err, ErrInvalidParams) {
				t.Fatalf("NewHash(saltLen=%d) error = %v, want ErrInvalidParams", saltLen, err)
			}
			return
		}
		if err != nil {
			t.Fatalf("NewHash(saltLen=%d) error = %v", saltLen, err)
		}

		if err := h.Check(hash, password); err != nil {
			t.Fatalf("Check(match) error = %v, want nil", err)
		}
		if err := h.Check(hash, password+"x"); !errors.Is(err, ErrMismatchedHashAndPassword) {
			t.Fatalf("Check(mismatch) error = %v, want ErrMismatchedHashAndPassword", err)
		}

		tm, mem, thr, err := h.Cost(hash)
		if err != nil {
			t.Fatalf("Cost() error = %v", err)
		}
		if tm != 1 || mem != 64 || thr != 1 {
			t.Fatalf("Cost() = (%d, %d, %d), want (1, 64, 1)", tm, mem, thr)
		}

		rehash, err := h.NeedsRehash(hash)
		if err != nil {
			t.Fatalf("NeedsRehash() error = %v", err)
		}
		if rehash {
			t.Fatalf("NeedsRehash() = true, want false")
		}
	})
}
