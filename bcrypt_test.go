package argon2

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestBcryptVerifyAndNeedsRehashCosts4And10(t *testing.T) {
	h := &Hasher{AcceptBcrypt: true}
	const pw = "correct horse battery staple"

	for _, cost := range []int{bcrypt.MinCost, bcrypt.DefaultCost} {
		raw, err := bcrypt.GenerateFromPassword([]byte(pw), cost)
		if err != nil {
			t.Fatalf("bcrypt.GenerateFromPassword(cost=%d) error = %v", cost, err)
		}
		hash := string(raw)

		if err := h.Check(hash, pw); err != nil {
			t.Errorf("Check(cost=%d, valid) error = %v, want nil", cost, err)
		}
		if err := h.Check(hash, "wrong password"); !errors.Is(err, ErrMismatchedHashAndPassword) {
			t.Errorf("Check(cost=%d, wrong) error = %v, want ErrMismatchedHashAndPassword", cost, err)
		}

		rehash, err := h.NeedsRehash(hash)
		if err != nil {
			t.Fatalf("NeedsRehash(cost=%d) error = %v", cost, err)
		}
		if !rehash {
			t.Errorf("NeedsRehash(cost=%d) = false, want true", cost)
		}

		if _, _, _, err := h.Cost(hash); !errors.Is(err, ErrUnsupportedHash) {
			t.Errorf("Hasher.Cost(cost=%d) error = %v, want ErrUnsupportedHash", cost, err)
		}
	}
}

func TestBcryptPrefixes(t *testing.T) {
	const pw = "correct horse battery staple"
	baseRaw, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt.GenerateFromPassword error = %v", err)
	}
	base := string(baseRaw)
	suffix := base[4:]

	h := &Hasher{AcceptBcrypt: true}
	defaultH := &Hasher{}

	for _, prefix := range []string{"$2a$", "$2b$", "$2y$"} {
		hash := prefix + suffix
		t.Run(prefix, func(t *testing.T) {
			if err := h.Check(hash, pw); err != nil {
				t.Errorf("Hasher{AcceptBcrypt: true}.Check(%s) = %v, want nil", prefix, err)
			}
			if err := h.Check(hash, "wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
				t.Errorf("Hasher{AcceptBcrypt: true}.Check(%s, wrong) = %v, want ErrMismatchedHashAndPassword", prefix, err)
			}
			rehash, err := h.NeedsRehash(hash)
			if err != nil || !rehash {
				t.Errorf("Hasher{AcceptBcrypt: true}.NeedsRehash(%s) = (%v, %v), want (true, nil)", prefix, rehash, err)
			}
			if _, _, _, err := h.Cost(hash); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("Hasher{AcceptBcrypt: true}.Cost(%s) = %v, want ErrUnsupportedHash", prefix, err)
			}

			// Default Hasher and package-level functions must reject bcrypt.
			if err := defaultH.Check(hash, pw); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("default Hasher.Check(%s) = %v, want ErrUnsupportedHash", prefix, err)
			}
			if err := Check(hash, pw); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("Check(%s) = %v, want ErrUnsupportedHash", prefix, err)
			}
			if _, err := NeedsRehash(hash, RecommendedTime, RecommendedMemory); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("NeedsRehash(%s) = %v, want ErrUnsupportedHash", prefix, err)
			}
			if _, _, _, err := Cost(hash); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("Cost(%s) = %v, want ErrUnsupportedHash", prefix, err)
			}
		})
	}
}

func TestBcryptCostLimits(t *testing.T) {
	const sampleBody = "N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	h := &Hasher{AcceptBcrypt: true}

	tooCostly := []struct {
		name string
		hash string
	}{
		{"2a cost 31", "$2a$31$" + sampleBody},
		{"2b cost 31", "$2b$31$" + sampleBody},
		{"2y cost 31", "$2y$31$" + sampleBody},
		{"2a cost 17", "$2a$17$" + sampleBody},
		{"2a cost 32", "$2a$32$" + sampleBody},
		{"2a cost 99", "$2a$99$" + sampleBody},
	}

	for _, tc := range tooCostly {
		t.Run(tc.name, func(t *testing.T) {
			if err := h.Check(tc.hash, "password"); !errors.Is(err, ErrHashTooCostly) {
				t.Errorf("Check() err = %v, want ErrHashTooCostly", err)
			}
			if _, err := h.NeedsRehash(tc.hash); !errors.Is(err, ErrHashTooCostly) {
				t.Errorf("NeedsRehash() err = %v, want ErrHashTooCostly", err)
			}
			if _, _, _, err := h.Cost(tc.hash); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("Cost() err = %v, want ErrUnsupportedHash", err)
			}
		})
	}

	// Custom MaxBcryptCost: 8 refuses cost 10 while accepting cost 8.
	hLimit8 := &Hasher{AcceptBcrypt: true, Limits: Limits{MaxBcryptCost: 8}}

	cost10Raw, err := bcrypt.GenerateFromPassword([]byte("pw"), 10)
	if err != nil {
		t.Fatalf("GenerateFromPassword(10) error = %v", err)
	}
	if err := hLimit8.Check(string(cost10Raw), "pw"); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("Check(cost=10, MaxBcryptCost=8) err = %v, want ErrHashTooCostly", err)
	}
	if _, err := hLimit8.NeedsRehash(string(cost10Raw)); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("NeedsRehash(cost=10, MaxBcryptCost=8) err = %v, want ErrHashTooCostly", err)
	}

	cost8Raw, err := bcrypt.GenerateFromPassword([]byte("pw"), 8)
	if err != nil {
		t.Fatalf("GenerateFromPassword(8) error = %v", err)
	}
	if err := hLimit8.Check(string(cost8Raw), "pw"); err != nil {
		t.Errorf("Check(cost=8, MaxBcryptCost=8) err = %v, want nil", err)
	}
	if rehash, err := hLimit8.NeedsRehash(string(cost8Raw)); err != nil || !rehash {
		t.Errorf("NeedsRehash(cost=8, MaxBcryptCost=8) = (%v, %v), want (true, nil)", rehash, err)
	}

	// Custom MaxBcryptCost: 31 allows cost 31 in NeedsRehash without running Blowfish.
	hLimit31 := &Hasher{AcceptBcrypt: true, Limits: Limits{MaxBcryptCost: 31}}
	if rehash, err := hLimit31.NeedsRehash("$2a$31$" + sampleBody); err != nil || !rehash {
		t.Errorf("NeedsRehash(cost=31, MaxBcryptCost=31) = (%v, %v), want (true, nil)", rehash, err)
	}

	// Custom MaxHashLen smaller than 60 rejects bcrypt hash as ErrHashTooCostly.
	hShortLen := &Hasher{AcceptBcrypt: true, Limits: Limits{MaxHashLen: 30}}
	if err := hShortLen.Check(string(cost8Raw), "pw"); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("Check(MaxHashLen=30) err = %v, want ErrHashTooCostly", err)
	}
	if _, err := hShortLen.NeedsRehash(string(cost8Raw)); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("NeedsRehash(MaxHashLen=30) err = %v, want ErrHashTooCostly", err)
	}
	if _, _, _, err := hShortLen.Cost(string(cost8Raw)); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("Cost(MaxHashLen=30) err = %v, want ErrHashTooCostly", err)
	}
}

func TestBcryptMalformedAndInvalidCost(t *testing.T) {
	const sampleSalt = "N9qo8uLOickgx2ZMRZoMye"
	const sampleDigest = "IjZAgcfl7p92ldGxad68LJZdL17lhWy"
	valid := "$2a$10$" + sampleSalt + sampleDigest

	h := &Hasher{AcceptBcrypt: true}

	invalidCases := []struct {
		name string
		hash string
	}{
		{"cost 03 below minimum", "$2a$03$" + sampleSalt + sampleDigest},
		{"cost 00 below minimum", "$2a$00$" + sampleSalt + sampleDigest},
		{"plus sign in cost", "$2a$+5$" + sampleSalt + sampleDigest},
		{"minus sign in cost", "$2a$-1$" + sampleSalt + sampleDigest},
		{"non-digit cost", "$2a$xx$" + sampleSalt + sampleDigest},
		{"missing dollar after cost", "$2a$10x" + sampleSalt + sampleDigest},
		{"too short 59 chars", valid[:59]},
		{"too short prefix only", "$2a$10$"},
		{"too long 61 chars", valid + "A"},
		{"invalid char in salt", "$2a$10$!" + sampleSalt[1:] + sampleDigest},
		{"invalid char in digest", "$2a$10$" + sampleSalt + sampleDigest[:30] + "!"},
		{"equals padding in digest", "$2a$10$" + sampleSalt + sampleDigest[:30] + "="},
		{"newline in digest", "$2a$10$" + sampleSalt + sampleDigest[:30] + "\n"},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := h.Check(tc.hash, "password"); !errors.Is(err, ErrInvalidHash) {
				t.Errorf("Check() err = %v, want ErrInvalidHash", err)
			}
			if _, err := h.NeedsRehash(tc.hash); !errors.Is(err, ErrInvalidHash) {
				t.Errorf("NeedsRehash() err = %v, want ErrInvalidHash", err)
			}
			if _, _, _, err := h.Cost(tc.hash); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("Cost() err = %v, want ErrUnsupportedHash", err)
			}
		})
	}

	// Cost 03 must still be ErrInvalidHash even if MaxBcryptCost is smaller than 3.
	hLimit2 := &Hasher{AcceptBcrypt: true, Limits: Limits{MaxBcryptCost: 2}}
	if err := hLimit2.Check("$2a$03$"+sampleSalt+sampleDigest, "password"); !errors.Is(err, ErrInvalidHash) {
		t.Errorf("Check(cost=03, MaxBcryptCost=2) err = %v, want ErrInvalidHash", err)
	}

	// Unsupported bcrypt variants without a/b/y minor version remain ErrUnsupportedHash.
	for _, unsupported := range []string{
		"$2$10$" + sampleSalt + sampleDigest,
		"$2x$10$" + sampleSalt + sampleDigest,
	} {
		if err := h.Check(unsupported, "password"); !errors.Is(err, ErrUnsupportedHash) {
			t.Errorf("Check(%q) err = %v, want ErrUnsupportedHash", unsupported, err)
		}
		if _, err := h.NeedsRehash(unsupported); !errors.Is(err, ErrUnsupportedHash) {
			t.Errorf("NeedsRehash(%q) err = %v, want ErrUnsupportedHash", unsupported, err)
		}
	}
}

func TestBcrypt100BytePassword(t *testing.T) {
	pwBytes := make([]byte, 100)
	for i := range pwBytes {
		pwBytes[i] = byte('a' + (i % 26))
	}
	pw100 := string(pwBytes)

	// Simulate an existing bcrypt hash created from the first 72 bytes.
	bcryptRaw, err := bcrypt.GenerateFromPassword(pwBytes[:72], bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt.GenerateFromPassword(72 bytes) error = %v", err)
	}
	stored := string(bcryptRaw)

	h := &Hasher{
		Time:         1,
		MemoryKB:     64,
		Threads:      1,
		AcceptBcrypt: true,
	}

	// Full 100-byte password must verify against the bcrypt hash.
	if err := h.Check(stored, pw100); err != nil {
		t.Fatalf("Check(bcrypt, 100-byte pw) error = %v, want nil", err)
	}

	// Changing byte 99 still matches bcrypt (which only inspects the first 72 bytes).
	mod99 := append([]byte(nil), pwBytes...)
	mod99[99] ^= 0x01
	if err := h.Check(stored, string(mod99)); err != nil {
		t.Errorf("Check(bcrypt, modified byte 99) error = %v, want nil", err)
	}

	// Changing byte 71 (within the 72-byte bcrypt prefix) must fail.
	mod71 := append([]byte(nil), pwBytes...)
	mod71[71] ^= 0x01
	if err := h.Check(stored, string(mod71)); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("Check(bcrypt, modified byte 71) error = %v, want ErrMismatchedHashAndPassword", err)
	}

	// Rehash at login produces an Argon2id hash covering all 100 bytes.
	rehash, err := h.NeedsRehash(stored)
	if err != nil || !rehash {
		t.Fatalf("NeedsRehash(bcrypt) = (%v, %v), want (true, nil)", rehash, err)
	}

	fresh, err := h.NewHash(pw100)
	if err != nil {
		t.Fatalf("NewHash(100-byte pw) error = %v", err)
	}
	if !strings.HasPrefix(fresh, "$argon2id$") {
		t.Fatalf("NewHash() = %q, want $argon2id$ prefix", fresh)
	}
	if err := h.Check(fresh, pw100); err != nil {
		t.Errorf("Check(argon2id, 100-byte pw) error = %v, want nil", err)
	}
	if err := h.Check(fresh, string(mod99)); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("Check(argon2id, modified byte 99) error = %v, want ErrMismatchedHashAndPassword", err)
	}
	if stale, err := h.NeedsRehash(fresh); err != nil || stale {
		t.Errorf("NeedsRehash(fresh) = (%v, %v), want (false, nil)", stale, err)
	}
}

func TestBcryptLoginMigrationPattern(t *testing.T) {
	const pw = "migrating-user-secret"
	raw, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword error = %v", err)
	}
	stored := string(raw)

	h := &Hasher{
		Time:         1,
		MemoryKB:     64,
		Threads:      1,
		AcceptBcrypt: true,
	}

	// Wrong password fails Check before migration runs.
	if err := h.Check(stored, "bad-password"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Fatalf("Check(wrong) = %v, want ErrMismatchedHashAndPassword", err)
	}

	// Successful login verifies bcrypt, sees NeedsRehash == true, and writes Argon2id.
	if err := h.Check(stored, pw); err != nil {
		t.Fatalf("Check(stored, pw) error = %v", err)
	}
	stale, err := h.NeedsRehash(stored)
	if err != nil {
		t.Fatalf("NeedsRehash(stored) error = %v", err)
	}
	if !stale {
		t.Fatalf("NeedsRehash(stored) = false, want true")
	}

	fresh, err := h.NewHash(pw)
	if err != nil {
		t.Fatalf("NewHash(pw) error = %v", err)
	}
	stored = fresh

	// Subsequent login verifies the Argon2id hash and requires no rehash.
	if err := h.Check(stored, pw); err != nil {
		t.Errorf("Check(fresh, pw) error = %v", err)
	}
	stale, err = h.NeedsRehash(stored)
	if err != nil {
		t.Fatalf("NeedsRehash(fresh) error = %v", err)
	}
	if stale {
		t.Errorf("NeedsRehash(fresh) = true, want false")
	}
}

func TestBcryptRequirePepper(t *testing.T) {
	const pw = "pepper-policy-test"
	raw, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword error = %v", err)
	}
	validHash := string(raw)

	h := &Hasher{
		AcceptBcrypt:  true,
		RequirePepper: true,
	}

	if err := h.Check(validHash, pw); !errors.Is(err, ErrPepperRequired) {
		t.Errorf("Check(valid bcrypt, RequirePepper) = %v, want ErrPepperRequired", err)
	}
	if err := h.Check(validHash, "wrong"); !errors.Is(err, ErrPepperRequired) {
		t.Errorf("Check(valid bcrypt, wrong pw, RequirePepper) = %v, want ErrPepperRequired", err)
	}
	if rehash, err := h.NeedsRehash(validHash); err != nil || !rehash {
		t.Errorf("NeedsRehash(valid bcrypt, RequirePepper) = (%v, %v), want (true, nil)", rehash, err)
	}
	if _, _, _, err := h.Cost(validHash); !errors.Is(err, ErrUnsupportedHash) {
		t.Errorf("Cost(valid bcrypt, RequirePepper) = %v, want ErrUnsupportedHash", err)
	}

	// Format and cost validation still precede RequirePepper.
	cost31 := "$2a$31$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	if err := h.Check(cost31, pw); !errors.Is(err, ErrHashTooCostly) {
		t.Errorf("Check(cost 31, RequirePepper) = %v, want ErrHashTooCostly", err)
	}
	if err := h.Check("$2a$03$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", pw); !errors.Is(err, ErrInvalidHash) {
		t.Errorf("Check(cost 03, RequirePepper) = %v, want ErrInvalidHash", err)
	}
}

func TestBcryptWithPepperConfigured(t *testing.T) {
	const pw = "migrate-to-peppered-argon2id"
	raw, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword error = %v", err)
	}
	stored := string(raw)

	validKey := make([]byte, 32)
	for i := range validKey {
		validKey[i] = byte(i + 1)
	}

	h := &Hasher{
		Time:         1,
		MemoryKB:     64,
		Threads:      1,
		AcceptBcrypt: true,
		Pepper:       &Pepper{ID: "k1", Key: validKey},
	}

	// bcrypt hashes are never peppered, so Check verifies the raw password even
	// when Pepper is configured (as long as RequirePepper is false).
	if err := h.Check(stored, pw); err != nil {
		t.Fatalf("Check(bcrypt, Pepper configured) error = %v, want nil", err)
	}
	if err := h.Check(stored, "wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("Check(bcrypt, wrong, Pepper configured) error = %v, want ErrMismatchedHashAndPassword", err)
	}

	rehash, err := h.NeedsRehash(stored)
	if err != nil || !rehash {
		t.Fatalf("NeedsRehash(bcrypt) = (%v, %v), want (true, nil)", rehash, err)
	}

	// Rehash writes a peppered Argon2id hash (pepper=k1) that verifies with h.
	fresh, err := h.NewHash(pw)
	if err != nil {
		t.Fatalf("NewHash() error = %v", err)
	}
	if !strings.Contains(fresh, ",pepper=k1$") {
		t.Fatalf("NewHash() = %q, want ,pepper=k1$ parameter", fresh)
	}
	if err := h.Check(fresh, pw); err != nil {
		t.Errorf("Check(peppered argon2id) error = %v, want nil", err)
	}
	if stale, err := h.NeedsRehash(fresh); err != nil || stale {
		t.Errorf("NeedsRehash(peppered argon2id) = (%v, %v), want (false, nil)", stale, err)
	}
	if err := (&Hasher{}).Check(fresh, pw); !errors.Is(err, ErrUnknownPepper) {
		t.Errorf("unpeppered Check(peppered argon2id) error = %v, want ErrUnknownPepper", err)
	}
}
