package argon2

import (
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"testing"
	stdtime "time"

	xargon2 "golang.org/x/crypto/argon2"
)

func buildTestPHC(t uint32, m uint32, p uint8, saltLen, keyLen int) string {
	salt := make([]byte, saltLen)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	key := xargon2.IDKey([]byte("password"), salt, t, m, p, uint32(keyLen))
	return encodePHC(m, t, p, "", salt, key)
}

func TestC2SPSaltBounds(t *testing.T) {
	// Write and read accept 8..48 byte salts across Hasher and v0.1 GenerateFromPassword.
	for _, saltLen := range []uint32{8, 48} {
		t.Run("write and read valid salt", func(t *testing.T) {
			h := &Hasher{Time: 1, MemoryKB: 64, Threads: 1, SaltLen: saltLen}
			encoded, err := h.NewHash("password")
			if err != nil {
				t.Fatalf("Hasher.NewHash(salt=%d) error = %v", saltLen, err)
			}
			if err := Check(encoded, "password"); err != nil {
				t.Errorf("Check(salt=%d) error = %v", saltLen, err)
			}
			if tm, mem, thr, err := Cost(encoded); err != nil || tm != 1 || mem != 64 || thr != 1 {
				t.Errorf("Cost(salt=%d) = (%d, %d, %d, %v), want (1, 64, 1, nil)", saltLen, tm, mem, thr, err)
			}

			legacyOut, err := GenerateFromPassword([]byte("password"), &Params{
				Memory:      8 * 1024,
				Iterations:  1,
				Parallelism: 1,
				SaltLength:  saltLen,
				KeyLength:   32,
			})
			if err != nil {
				t.Fatalf("GenerateFromPassword(salt=%d) error = %v", saltLen, err)
			}
			if err := Check(string(legacyOut), "password"); err != nil {
				t.Errorf("Check(GenerateFromPassword salt=%d) error = %v", saltLen, err)
			}
			if tm, mem, thr, err := Cost(string(legacyOut)); err != nil || tm != 1 || mem != 8*1024 || thr != 1 {
				t.Errorf("Cost(GenerateFromPassword salt=%d) = (%d, %d, %d, %v), want (1, 8192, 1, nil)", saltLen, tm, mem, thr, err)
			}
		})
	}

	// Write rejects 49 and 64 byte salts with ErrInvalidParams (C2SP caps generated salts at 48 bytes).
	for _, saltLen := range []uint32{49, 64} {
		t.Run("write rejects salt over 48", func(t *testing.T) {
			h := &Hasher{Time: 1, MemoryKB: 64, Threads: 1, SaltLen: saltLen}
			if _, err := h.NewHash("password"); !errors.Is(err, ErrInvalidParams) {
				t.Errorf("Hasher.NewHash(salt=%d) err = %v, want ErrInvalidParams", saltLen, err)
			}
			_, err := GenerateFromPassword([]byte("password"), &Params{
				Memory:      8 * 1024,
				Iterations:  1,
				Parallelism: 1,
				SaltLength:  saltLen,
				KeyLength:   32,
			})
			if !errors.Is(err, ErrInvalidParams) {
				t.Errorf("GenerateFromPassword(salt=%d) err = %v, want ErrInvalidParams", saltLen, err)
			}
		})
	}

	// Read still accepts 8, 48, 49, and 64 byte salts so hashes written by older releases verify.
	for _, saltLen := range []int{8, 48, 49, 64} {
		t.Run("read accepts salt up to 64", func(t *testing.T) {
			encoded := buildTestPHC(1, 64, 1, saltLen, 32)
			if err := Check(encoded, "password"); err != nil {
				t.Errorf("Check(salt=%d) error = %v", saltLen, err)
			}
			if err := Check(encoded, "wrong"); !errors.Is(err, ErrMismatchedHashAndPassword) {
				t.Errorf("Check(salt=%d, wrong) error = %v, want ErrMismatchedHashAndPassword", saltLen, err)
			}
			if tm, mem, thr, err := Cost(encoded); err != nil || tm != 1 || mem != 64 || thr != 1 {
				t.Errorf("Cost(salt=%d) = (%d, %d, %d, %v), want (1, 64, 1, nil)", saltLen, tm, mem, thr, err)
			}
		})
	}

	// Read rejects 7 and 65 byte salts with ErrInvalidHash.
	for _, saltLen := range []int{7, 65} {
		t.Run("read rejects out-of-range salt", func(t *testing.T) {
			encoded := buildTestPHC(1, 64, 1, saltLen, 32)
			if err := Check(encoded, "password"); !errors.Is(err, ErrInvalidHash) {
				t.Errorf("Check(salt=%d) err = %v, want ErrInvalidHash", saltLen, err)
			}
			if _, _, _, err := Cost(encoded); !errors.Is(err, ErrInvalidHash) {
				t.Errorf("Cost(salt=%d) err = %v, want ErrInvalidHash", saltLen, err)
			}
		})
	}
}

func TestC2SPOutputKeyBounds(t *testing.T) {
	// Outputs of 16..64 bytes are accepted on read.
	for _, keyLen := range []int{16, 24, 32, 48, 64} {
		encoded := buildTestPHC(1, 64, 1, 16, keyLen)
		if err := Check(encoded, "password"); err != nil {
			t.Errorf("Check(keyLen=%d) error = %v", keyLen, err)
		}
		if tm, mem, thr, err := Cost(encoded); err != nil || tm != 1 || mem != 64 || thr != 1 {
			t.Errorf("Cost(keyLen=%d) = (%d, %d, %d, %v), want (1, 64, 1, nil)", keyLen, tm, mem, thr, err)
		}
	}

	// Outputs of 12..15 bytes are rejected with ErrInvalidHash: this package
	// enforces a 16-byte minimum tag length on read, stricter than the C2SP
	// spec's 12-byte minimum on purpose.
	for _, keyLen := range []int{12, 13, 14, 15} {
		encoded := buildTestPHC(1, 64, 1, 16, keyLen)
		if err := Check(encoded, "password"); !errors.Is(err, ErrInvalidHash) {
			t.Errorf("Check(keyLen=%d) err = %v, want ErrInvalidHash", keyLen, err)
		}
		if _, _, _, err := Cost(encoded); !errors.Is(err, ErrInvalidHash) {
			t.Errorf("Cost(keyLen=%d) err = %v, want ErrInvalidHash", keyLen, err)
		}
	}
}

func TestC2SPUnsupportedParams(t *testing.T) {
	const salt = "c29tZXNhbHQ"
	const key = "CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"

	cases := []struct {
		name string
		hash string
	}{
		{"keyid only", "$argon2id$v=19$m=65536,t=2,p=1,keyid=abc$" + salt + "$" + key},
		{"data only", "$argon2id$v=19$m=65536,t=2,p=1,data=xyz$" + salt + "$" + key},
		{"keyid and data", "$argon2id$v=19$m=65536,t=2,p=1,keyid=abc,data=xyz$" + salt + "$" + key},
		{"data and keyid", "$argon2id$v=19$m=65536,t=2,p=1,data=xyz,keyid=abc$" + salt + "$" + key},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := Check(tc.hash, "password"); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("Check() err = %v, want ErrUnsupportedHash", err)
			}
			if _, _, _, err := Cost(tc.hash); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("Cost() err = %v, want ErrUnsupportedHash", err)
			}
			if _, err := NeedsRehash(tc.hash, RecommendedTime, RecommendedMemory); !errors.Is(err, ErrUnsupportedHash) {
				t.Errorf("NeedsRehash() err = %v, want ErrUnsupportedHash", err)
			}
		})
	}
}

func TestC2SPSpecExample(t *testing.T) {
	// Example from https://c2sp.org/phc-strings (Argon2 Encoding section).
	// The spec computed this vector with Argon2's secret input ("pepper"), which
	// golang.org/x/crypto/argon2 does not expose, so Cost parses its parameters
	// while Check("hunter2") returns ErrMismatchedHashAndPassword.
	const example = "$argon2id$v=19$m=65536,t=2,p=1$gZiV/M1gPc22ElAH/Jh1Hw$CWOrkoo7oJBQ/iyh7uJ0LO2aLEfrHwTWllSAxT0zRno"

	tm, mem, thr, err := Cost(example)
	if err != nil {
		t.Fatalf("Cost(C2SP example) error = %v", err)
	}
	if tm != 2 || mem != 65536 || thr != 1 {
		t.Errorf("Cost(C2SP example) = (%d, %d, %d), want (2, 65536, 1)", tm, mem, thr)
	}

	if err := Check(example, "hunter2"); !errors.Is(err, ErrMismatchedHashAndPassword) {
		t.Errorf("Check(C2SP example, \"hunter2\") = %v, want ErrMismatchedHashAndPassword", err)
	}
}

func TestC2SPWriteGrammar(t *testing.T) {
	// Canonical decimal pattern per C2SP: 0 or [1-9][0-9]* with bounded digit counts.
	c2spPattern := regexp.MustCompile(
		`^\$argon2id\$v=19\$m=([1-9][0-9]{0,9}),t=([1-9][0-9]{0,9}),p=([1-9][0-9]{0,2})\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$`,
	)

	assertGrammar := func(t *testing.T, encoded string) {
		t.Helper()
		m := c2spPattern.FindStringSubmatch(encoded)
		if m == nil {
			t.Fatalf("encoded hash %q does not match C2SP Argon2 grammar", encoded)
		}
		for _, field := range []struct {
			name string
			raw  string
		}{
			{"salt", m[4]},
			{"hash", m[5]},
		} {
			if len(field.raw)%4 == 1 {
				t.Errorf("%s %q has invalid unpadded base64 length mod 4 == 1", field.name, field.raw)
			}
			decoded, err := base64.RawStdEncoding.Strict().DecodeString(field.raw)
			if err != nil {
				t.Errorf("%s %q Strict().DecodeString failed: %v", field.name, field.raw, err)
				continue
			}
			if reencoded := base64.RawStdEncoding.EncodeToString(decoded); reencoded != field.raw {
				t.Errorf("%s base64 round-trip = %q, want %q", field.name, reencoded, field.raw)
			}
		}
	}

	pkgHash, err := NewHash("password", 1, minMemoryKB)
	if err != nil {
		t.Fatalf("NewHash() error = %v", err)
	}
	assertGrammar(t, pkgHash)

	for _, tc := range []struct {
		name    string
		saltLen uint32
		keyLen  uint32
	}{
		{"Hasher min salt 8, min key 32", 8, 32},
		{"Hasher max salt 48, max key 64", 48, 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := (&Hasher{
				Time:     1,
				MemoryKB: 64,
				Threads:  1,
				SaltLen:  tc.saltLen,
				KeyLen:   tc.keyLen,
			}).NewHash("password")
			if err != nil {
				t.Fatalf("Hasher.NewHash() error = %v", err)
			}
			assertGrammar(t, out)
		})
	}

	for _, tc := range []struct {
		name    string
		saltLen uint32
		keyLen  uint32
	}{
		{"GenerateFromPassword min salt 8, min key 16", 8, 16},
		{"GenerateFromPassword max salt 48, max key 64", 48, 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := GenerateFromPassword([]byte("password"), &Params{
				Memory:      8 * 1024,
				Iterations:  1,
				Parallelism: 1,
				SaltLength:  tc.saltLen,
				KeyLength:   tc.keyLen,
			})
			if err != nil {
				t.Fatalf("GenerateFromPassword() error = %v", err)
			}
			assertGrammar(t, string(out))
		})
	}
}

func TestC2SPPackageMemoryFloor(t *testing.T) {
	if _, err := NewHash("password", 3, 64); !errors.Is(err, ErrInvalidParams) {
		t.Errorf("NewHash(3, 64) err = %v, want ErrInvalidParams", err)
	}
	if _, err := Calibrate(500*stdtime.Millisecond, 64); !errors.Is(err, ErrInvalidParams) {
		t.Errorf("Calibrate(500ms, 64) err = %v, want ErrInvalidParams", err)
	}

	lowMemHash, err := (&Hasher{Time: 3, MemoryKB: 64, Threads: 1}).NewHash("password")
	if err != nil {
		t.Fatalf("Hasher.NewHash(3, 64) error = %v", err)
	}
	if _, err := NeedsRehash(lowMemHash, 3, 64); !errors.Is(err, ErrInvalidParams) {
		t.Errorf("NeedsRehash(lowMemHash, 3, 64) err = %v, want ErrInvalidParams", err)
	}

	// Package-level Check and Cost still read low-memory stored hashes.
	if err := Check(lowMemHash, "password"); err != nil {
		t.Errorf("Check(lowMemHash) error = %v", err)
	}
	tm, mem, thr, err := Cost(lowMemHash)
	if err != nil {
		t.Fatalf("Cost(lowMemHash) error = %v", err)
	}
	if tm != 3 || mem != 64 || thr != 1 {
		t.Errorf("Cost(lowMemHash) = (%d, %d, %d), want (3, 64, 1)", tm, mem, thr)
	}

	// Ensure no stray whitespace/newlines in generated hashes.
	if strings.ContainsAny(lowMemHash, " \t\r\n") {
		t.Errorf("lowMemHash contains whitespace: %q", lowMemHash)
	}
}
