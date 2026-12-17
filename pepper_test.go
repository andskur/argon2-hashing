package argon2

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"

	xargon2 "golang.org/x/crypto/argon2"
)

func makeTestKey(seed byte, n int) []byte {
	k := make([]byte, n)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func TestPepperRoundTrip(t *testing.T) {
	cases := []struct {
		name   string
		id     string
		keyLen int
	}{
		{"1-char id, 32-byte key", "a", 32},
		{"standard id, 32-byte key", "prod-2026-01", 32},
		{"16-char id, 64-byte key", "prod-2026-12-v01", 64},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &Hasher{
				Time:     1,
				MemoryKB: 64,
				Threads:  1,
				Pepper: &Pepper{
					ID:  tc.id,
					Key: makeTestKey(1, tc.keyLen),
				},
			}

			hash, err := h.NewHash("correct horse battery staple")
			if err != nil {
				t.Fatalf("NewHash() error = %v", err)
			}

			wantPrefix := "$argon2id$v=19$m=64,t=1,p=1,pepper=" + tc.id + "$"
			if !strings.HasPrefix(hash, wantPrefix) {
				t.Fatalf("NewHash() = %q, want prefix %q", hash, wantPrefix)
			}

			// Verify pepper=<ID> is the last parameter after p=.
			parts := strings.Split(hash, "$")
			if len(parts) != 6 {
				t.Fatalf("PHC segment count = %d, want 6", len(parts))
			}
			params := strings.Split(parts[3], ",")
			if len(params) != 4 || params[2] != "p=1" || params[3] != "pepper="+tc.id {
				t.Fatalf("PHC params = %q, want pepper=%s last after p=", parts[3], tc.id)
			}

			if err := h.Check(hash, "correct horse battery staple"); err != nil {
				t.Errorf("Check(valid) error = %v, want nil", err)
			}

			rehash, err := h.NeedsRehash(hash)
			if err != nil {
				t.Fatalf("NeedsRehash() error = %v", err)
			}
			if rehash {
				t.Errorf("NeedsRehash() = true, want false")
			}

			tm, mem, thr, err := h.Cost(hash)
			if err != nil {
				t.Fatalf("Cost() error = %v", err)
			}
			if tm != 1 || mem != 64 || thr != 1 {
				t.Errorf("Cost() = (%d, %d, %d), want (1, 64, 1)", tm, mem, thr)
			}
		})
	}
}

func TestPepperWrongPasswordAndWrongKey(t *testing.T) {
	key1 := makeTestKey(10, 32)
	key2 := makeTestKey(20, 32)

	h1 := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		Pepper:   &Pepper{ID: "k1", Key: key1},
	}

	hash, err := h1.NewHash("hunter2")
	if err != nil {
		t.Fatalf("NewHash() error = %v", err)
	}

	if err := h1.Check(hash, "wrong-password"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("Check(wrong password) = %v, want ErrMismatchedHashAndPassword", err)
	}

	// Same ID "k1" but different key bytes must fail verification with mismatch.
	hWrongKey := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		Pepper:   &Pepper{ID: "k1", Key: key2},
	}
	if err := hWrongKey.Check(hash, "hunter2"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("Check(wrong key with same ID) = %v, want ErrMismatchedHashAndPassword", err)
	}
}

func TestPepperKeyRotation(t *testing.T) {
	k0 := makeTestKey(1, 32)
	k1 := makeTestKey(2, 32)
	k2 := makeTestKey(3, 32)

	hOld := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		Pepper:   &Pepper{ID: "k1", Key: k1},
	}
	oldHash, err := hOld.NewHash("rotate-me")
	if err != nil {
		t.Fatalf("hOld.NewHash() error = %v", err)
	}

	// Rotate to k2 while keeping k0 and k1 in Previous.
	hRotated := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		Pepper: &Pepper{
			ID:  "k2",
			Key: k2,
			Previous: map[string][]byte{
				"k0": k0,
				"k1": k1,
			},
		},
	}

	if err := hRotated.Check(oldHash, "rotate-me"); err != nil {
		t.Fatalf("hRotated.Check(oldHash) error = %v, want nil", err)
	}
	if err := hRotated.Check(oldHash, "wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("hRotated.Check(oldHash, wrong) = %v, want ErrMismatchedHashAndPassword", err)
	}

	rehash, err := hRotated.NeedsRehash(oldHash)
	if err != nil {
		t.Fatalf("hRotated.NeedsRehash(oldHash) error = %v", err)
	}
	if !rehash {
		t.Errorf("hRotated.NeedsRehash(oldHash) = false, want true")
	}

	// Rehash produces a hash tagged with the current ID k2.
	newHash, err := hRotated.NewHash("rotate-me")
	if err != nil {
		t.Fatalf("hRotated.NewHash() error = %v", err)
	}
	if !strings.Contains(newHash, ",pepper=k2$") {
		t.Fatalf("hRotated.NewHash() = %q, want pepper=k2", newHash)
	}
	if err := hRotated.Check(newHash, "rotate-me"); err != nil {
		t.Errorf("hRotated.Check(newHash) error = %v, want nil", err)
	}
	rehash, err = hRotated.NeedsRehash(newHash)
	if err != nil {
		t.Fatalf("hRotated.NeedsRehash(newHash) error = %v", err)
	}
	if rehash {
		t.Errorf("hRotated.NeedsRehash(newHash) = true, want false")
	}

	// Retire k1 completely by removing it from Previous.
	hRetired := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		Pepper: &Pepper{
			ID:  "k2",
			Key: k2,
		},
	}
	if err := hRetired.Check(oldHash, "rotate-me"); !errors.Is(err, ErrUnknownPepper) {
		t.Errorf("hRetired.Check(oldHash) = %v, want ErrUnknownPepper", err)
	}
	if err := hRetired.Check(newHash, "rotate-me"); err != nil {
		t.Errorf("hRetired.Check(newHash) error = %v, want nil", err)
	}
}

func TestPepperUnknownIDAndNoPepperConfigured(t *testing.T) {
	k1 := makeTestKey(11, 32)
	k2 := makeTestKey(22, 32)

	h1 := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		Pepper:   &Pepper{ID: "k1", Key: k1},
	}
	pepHash, err := h1.NewHash("secret")
	if err != nil {
		t.Fatalf("NewHash() error = %v", err)
	}

	// Hasher with a different pepper ID and no Previous entry.
	h2 := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		Pepper:   &Pepper{ID: "k2", Key: k2},
	}
	if err := h2.Check(pepHash, "secret"); !errors.Is(err, ErrUnknownPepper) {
		t.Errorf("h2.Check(pepHash) = %v, want ErrUnknownPepper", err)
	}
	rehash, err := h2.NeedsRehash(pepHash)
	if err != nil || !rehash {
		t.Errorf("h2.NeedsRehash(pepHash) = (%v, %v), want (true, nil)", rehash, err)
	}

	// Hasher with Pepper == nil (including nil *Hasher and package-level Check).
	noPepper := &Hasher{Time: 1, MemoryKB: 64, Threads: 1}
	if err := noPepper.Check(pepHash, "secret"); !errors.Is(err, ErrUnknownPepper) {
		t.Errorf("noPepper.Check(pepHash) = %v, want ErrUnknownPepper", err)
	}
	if err := (*Hasher)(nil).Check(pepHash, "secret"); !errors.Is(err, ErrUnknownPepper) {
		t.Errorf("nil Hasher.Check(pepHash) = %v, want ErrUnknownPepper", err)
	}
	if err := Check(pepHash, "secret"); !errors.Is(err, ErrUnknownPepper) {
		t.Errorf("package Check(pepHash) = %v, want ErrUnknownPepper", err)
	}
	rehash, err = noPepper.NeedsRehash(pepHash)
	if err != nil || !rehash {
		t.Errorf("noPepper.NeedsRehash(pepHash) = (%v, %v), want (true, nil)", rehash, err)
	}

	// Pepper == nil with RequirePepper == true on a peppered hash still returns ErrUnknownPepper.
	noPepRequired := &Hasher{Time: 1, MemoryKB: 64, Threads: 1, RequirePepper: true}
	if err := noPepRequired.Check(pepHash, "secret"); !errors.Is(err, ErrUnknownPepper) {
		t.Errorf("noPepRequired.Check(pepHash) = %v, want ErrUnknownPepper", err)
	}
}

func TestPepperOnUnpepperedHashAndRequirePepper(t *testing.T) {
	base := &Hasher{Time: 1, MemoryKB: 64, Threads: 1}
	unpepperedHash, err := base.NewHash("legacy-pw")
	if err != nil {
		t.Fatalf("NewHash() error = %v", err)
	}

	k1 := makeTestKey(33, 32)

	// Unpeppered hash checked with Pepper configured, RequirePepper: false.
	hOptional := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		Pepper:   &Pepper{ID: "k1", Key: k1},
	}
	if err := hOptional.Check(unpepperedHash, "legacy-pw"); err != nil {
		t.Errorf("hOptional.Check(unpeppered) = %v, want nil", err)
	}
	if err := hOptional.Check(unpepperedHash, "wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("hOptional.Check(unpeppered, wrong) = %v, want ErrMismatchedHashAndPassword", err)
	}
	rehash, err := hOptional.NeedsRehash(unpepperedHash)
	if err != nil || !rehash {
		t.Errorf("hOptional.NeedsRehash(unpeppered) = (%v, %v), want (true, nil)", rehash, err)
	}

	// Unpeppered hash checked with RequirePepper: true (both with Pepper set and Pepper == nil).
	for _, tc := range []struct {
		name   string
		hasher *Hasher
	}{
		{
			name:   "RequirePepper with Pepper set",
			hasher: &Hasher{Time: 1, MemoryKB: 64, Threads: 1, Pepper: &Pepper{ID: "k1", Key: k1}, RequirePepper: true},
		},
		{
			name:   "RequirePepper with Pepper nil",
			hasher: &Hasher{Time: 1, MemoryKB: 64, Threads: 1, RequirePepper: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.hasher.Check(unpepperedHash, "legacy-pw"); !errors.Is(err, ErrPepperRequired) {
				t.Errorf("Check(unpeppered) = %v, want ErrPepperRequired", err)
			}
			rehash, err := tc.hasher.NeedsRehash(unpepperedHash)
			if err != nil || !rehash {
				t.Errorf("NeedsRehash(unpeppered) = (%v, %v), want (true, nil)", rehash, err)
			}
		})
	}

	// RequirePepper with valid Pepper can hash and verify new hashes.
	hRequired := &Hasher{
		Time:          1,
		MemoryKB:      64,
		Threads:       1,
		Pepper:        &Pepper{ID: "k1", Key: k1},
		RequirePepper: true,
	}
	pepperedHash, err := hRequired.NewHash("new-pw")
	if err != nil {
		t.Fatalf("hRequired.NewHash() error = %v", err)
	}
	if err := hRequired.Check(pepperedHash, "new-pw"); err != nil {
		t.Errorf("hRequired.Check(peppered) = %v, want nil", err)
	}
	rehash, err = hRequired.NeedsRehash(pepperedHash)
	if err != nil || rehash {
		t.Errorf("hRequired.NeedsRehash(peppered) = (%v, %v), want (false, nil)", rehash, err)
	}
}

func TestPepperInvalidConfigs(t *testing.T) {
	validKey := makeTestKey(44, 32)
	sampleHash := "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"

	invalidPeppers := []struct {
		name   string
		pepper *Pepper
	}{
		{"empty ID", &Pepper{ID: "", Key: validKey}},
		{"uppercase ID", &Pepper{ID: "K1", Key: validKey}},
		{"underscore in ID", &Pepper{ID: "k_1", Key: validKey}},
		{"space in ID", &Pepper{ID: "k 1", Key: validKey}},
		{"ID longer than 16 chars", &Pepper{ID: "12345678901234567", Key: validKey}},
		{"nil key", &Pepper{ID: "k1", Key: nil}},
		{"short key 31 bytes", &Pepper{ID: "k1", Key: make([]byte, 31)}},
		{"Previous empty ID", &Pepper{ID: "k1", Key: validKey, Previous: map[string][]byte{"": validKey}}},
		{"Previous invalid ID", &Pepper{ID: "k1", Key: validKey, Previous: map[string][]byte{"K0": validKey}}},
		{"Previous ID too long", &Pepper{ID: "k1", Key: validKey, Previous: map[string][]byte{"12345678901234567": validKey}}},
		{"Previous nil key", &Pepper{ID: "k1", Key: validKey, Previous: map[string][]byte{"k0": nil}}},
		{"Previous short key", &Pepper{ID: "k1", Key: validKey, Previous: map[string][]byte{"k0": make([]byte, 31)}}},
		{"Previous contains current ID", &Pepper{ID: "k1", Key: validKey, Previous: map[string][]byte{"k1": validKey}}},
	}

	for _, tc := range invalidPeppers {
		for _, req := range []bool{false, true} {
			h := &Hasher{
				Time:          1,
				MemoryKB:      64,
				Threads:       1,
				Pepper:        tc.pepper,
				RequirePepper: req,
			}
			if _, err := h.NewHash("password"); !errors.Is(err, ErrInvalidParams) {
				t.Errorf("%s (RequirePepper=%v): NewHash() = %v, want ErrInvalidParams", tc.name, req, err)
			}
			if err := h.Check(sampleHash, "password"); !errors.Is(err, ErrInvalidParams) {
				t.Errorf("%s (RequirePepper=%v): Check() = %v, want ErrInvalidParams", tc.name, req, err)
			}
			if _, err := h.NeedsRehash(sampleHash); !errors.Is(err, ErrInvalidParams) {
				t.Errorf("%s (RequirePepper=%v): NeedsRehash() = %v, want ErrInvalidParams", tc.name, req, err)
			}
		}
	}
}

func TestPepperMatchesDirectHMACAndIDKey(t *testing.T) {
	pepperKey := makeTestKey(77, 32)
	password := "p@ssw0rd-with-pepper"

	h := &Hasher{
		Time:     2,
		MemoryKB: 256,
		Threads:  1,
		Pepper:   &Pepper{ID: "v1", Key: pepperKey},
	}

	encoded, err := h.NewHash(password)
	if err != nil {
		t.Fatalf("NewHash() error = %v", err)
	}

	parts := strings.Split(encoded, "$")
	if len(parts) != 6 {
		t.Fatalf("encoded hash segments = %d, want 6", len(parts))
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil {
		t.Fatalf("DecodeString(salt) error = %v", err)
	}
	gotKey, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil {
		t.Fatalf("DecodeString(key) error = %v", err)
	}

	mac := hmac.New(sha256.New, pepperKey)
	mac.Write([]byte(password))
	preHashed := mac.Sum(nil)

	wantKey := xargon2.IDKey(preHashed, salt, 2, 256, 1, 32)
	if !bytes.Equal(gotKey, wantKey) {
		t.Fatalf("derived key does not match x/crypto/argon2.IDKey(HMAC-SHA256(key, pw), salt, ...)")
	}

	// Verify that a hash constructed directly via x/crypto/argon2.IDKey verifies cleanly.
	directSalt := []byte("0123456789abcdef")
	directKey := xargon2.IDKey(preHashed, directSalt, 2, 256, 1, 32)
	directPHC := "$argon2id$v=19$m=256,t=2,p=1,pepper=v1$" +
		base64.RawStdEncoding.EncodeToString(directSalt) + "$" +
		base64.RawStdEncoding.EncodeToString(directKey)
	if err := h.Check(directPHC, password); err != nil {
		t.Errorf("Check(directPHC) = %v, want nil", err)
	}
}

func TestPepperConcurrentUse(t *testing.T) {
	k1 := makeTestKey(101, 32)
	k2 := makeTestKey(202, 32)

	h1 := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		Pepper:   &Pepper{ID: "k1", Key: k1},
	}
	retiredHash, err := h1.NewHash("retired-secret")
	if err != nil {
		t.Fatalf("h1.NewHash() error = %v", err)
	}

	h := &Hasher{
		Time:     1,
		MemoryKB: 64,
		Threads:  1,
		Pepper: &Pepper{
			ID:       "k2",
			Key:      k2,
			Previous: map[string][]byte{"k1": k1},
		},
	}
	currentHash, err := h.NewHash("current-secret")
	if err != nil {
		t.Fatalf("h.NewHash() error = %v", err)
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
				if err := h.Check(currentHash, "current-secret"); err != nil {
					t.Errorf("goroutine %d Check(current) error: %v", id, err)
					return
				}
				if err := h.Check(retiredHash, "retired-secret"); err != nil {
					t.Errorf("goroutine %d Check(retired) error: %v", id, err)
					return
				}
				if err := h.Check(retiredHash, "wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
					t.Errorf("goroutine %d Check(wrong) = %v, want ErrMismatchedHashAndPassword", id, err)
					return
				}
				rehash, err := h.NeedsRehash(retiredHash)
				if err != nil || !rehash {
					t.Errorf("goroutine %d NeedsRehash(retired) = (%v, %v), want (true, nil)", id, rehash, err)
					return
				}
				rehash, err = h.NeedsRehash(currentHash)
				if err != nil || rehash {
					t.Errorf("goroutine %d NeedsRehash(current) = (%v, %v), want (false, nil)", id, rehash, err)
					return
				}
				tm, mem, thr, err := h.Cost(retiredHash)
				if err != nil || tm != 1 || mem != 64 || thr != 1 {
					t.Errorf("goroutine %d Cost = (%d, %d, %d, %v), want (1, 64, 1, nil)", id, tm, mem, thr, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
