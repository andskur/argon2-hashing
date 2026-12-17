package argon2

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

type malformedCase struct {
	name        string
	hash        string
	hasher      *Hasher
	wantErr     error
	wantCostErr error
}

func malformedTableCases() []malformedCase {
	validSalt := "c29tZXNhbHQ"
	validKey := "CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	legacySalt := "6pAg+fVI2vB9uenAuOTK0A"
	legacyKey := "VPg50e+vxRnvQ8dIFSg1HFNYHYcxEW+Dx47O6vipImU"

	shortSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 7))
	longSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	shortKey := base64.RawStdEncoding.EncodeToString(make([]byte, 15))
	longKey := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	key16 := base64.RawStdEncoding.EncodeToString(make([]byte, 16))

	const bcryptSalt = "N9qo8uLOickgx2ZMRZoMye"
	const bcryptDigest = "IjZAgcfl7p92ldGxad68LJZdL17lhWy"
	validBcrypt := "$2a$10$" + bcryptSalt + bcryptDigest

	customMemHasher := &Hasher{Limits: Limits{MaxMemoryKB: 512, MaxTime: 32, MaxThreads: 64, MaxHashLen: 512}}
	bcryptHasher := &Hasher{AcceptBcrypt: true}

	return []malformedCase{
		// General length and prefix cases.
		{name: "empty string", hash: "", wantErr: ErrInvalidHash},
		{name: "600-char garbage string", hash: strings.Repeat("x", 600), wantErr: ErrHashTooCostly},
		{name: "600-char PHC string", hash: "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + strings.Repeat("A", 600), wantErr: ErrHashTooCostly},
		{name: "600-char PHC salt", hash: "$argon2id$v=19$m=64,t=1,p=1$" + strings.Repeat("A", 600) + "$" + validKey, wantErr: ErrHashTooCostly},
		{name: "600-char legacy string", hash: "argon2id$19$65536$3$2$" + legacySalt + "$" + strings.Repeat("A", 600), wantErr: ErrHashTooCostly},
		{name: "wrong prefix plain", hash: "not-a-hash", wantErr: ErrInvalidHash},
		{name: "wrong prefix dollar only", hash: "$", wantErr: ErrInvalidHash},
		{name: "wrong prefix single segment", hash: "$foo", wantErr: ErrInvalidHash},
		{name: "wrong prefix double dollar", hash: "$$v=19$m=64,t=1,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "wrong prefix truncated $argon2id", hash: "$argon2id", wantErr: ErrInvalidHash},
		{name: "wrong prefix $scrypt$", hash: "$scrypt$ln=16384,r=8,p=1$" + validSalt + "$" + validKey, wantErr: ErrUnsupportedHash},
		{name: "wrong prefix $pbkdf2-sha256$", hash: "$pbkdf2-sha256$i=10000$" + validSalt + "$" + validKey, wantErr: ErrUnsupportedHash},

		// Unsupported variants.
		{name: "PHC argon2i", hash: "$argon2i$v=19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrUnsupportedHash},
		{name: "PHC argon2d", hash: "$argon2d$v=19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrUnsupportedHash},

		// Version checks.
		{name: "PHC missing v= means v16", hash: "$argon2id$m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrIncompatibleVersion},
		{name: "PHC v=16", hash: "$argon2id$v=16$m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrIncompatibleVersion},
		{name: "PHC v=0", hash: "$argon2id$v=0$m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrIncompatibleVersion},
		{name: "PHC v=20", hash: "$argon2id$v=20$m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrIncompatibleVersion},
		{name: "PHC missing v= prefix", hash: "$argon2id$19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC leading zero in v", hash: "$argon2id$v=019$m=256,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC non-numeric v", hash: "$argon2id$v=abc$m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC negative v", hash: "$argon2id$v=-19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},

		// Extra / unsupported / misordered PHC parameters.
		{name: "PHC keyid at end", hash: "$argon2id$v=19$m=65536,t=2,p=1,keyid=abc$" + validSalt + "$" + validKey, wantErr: ErrUnsupportedHash},
		{name: "PHC keyid first", hash: "$argon2id$v=19$keyid=abc,m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrUnsupportedHash},
		{name: "PHC data at end", hash: "$argon2id$v=19$m=65536,t=2,p=1,data=abc$" + validSalt + "$" + validKey, wantErr: ErrUnsupportedHash},
		{name: "PHC data first", hash: "$argon2id$v=19$data=abc,m=65536,t=2,p=1$" + validSalt + "$" + validKey, wantErr: ErrUnsupportedHash},
		{name: "PHC extra parameter unknown", hash: "$argon2id$v=19$m=65536,t=2,p=1,foo=bar$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC extra parameter after pepper", hash: "$argon2id$v=19$m=65536,t=2,p=1,pepper=k1,foo=bar$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC trailing comma in params", hash: "$argon2id$v=19$m=65536,t=2,p=1,$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC wrong param order t,m,p", hash: "$argon2id$v=19$t=2,m=65536,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC too few segments", hash: "$argon2id$v=19$m=65536,t=2,p=1$" + validSalt, wantErr: ErrInvalidHash},
		{name: "PHC too many segments", hash: "$argon2id$v=19$m=65536,t=2,p=1$" + validSalt + "$" + validKey + "$extra", wantErr: ErrInvalidHash},

		// PHC cost bounds, leading zeros, non-numeric, and negative numbers.
		{name: "PHC t=0", hash: "$argon2id$v=19$m=64,t=0,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC p=0", hash: "$argon2id$v=19$m=64,t=1,p=0$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC p=256 uint8 overflow", hash: "$argon2id$v=19$m=65536,t=1,p=256$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC m=0 below 8*p", hash: "$argon2id$v=19$m=0,t=1,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC m=7 below 8*p (p=1)", hash: "$argon2id$v=19$m=7,t=1,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC m=15 below 8*p (p=2)", hash: "$argon2id$v=19$m=15,t=1,p=2$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC m above default MaxMemoryKB", hash: "$argon2id$v=19$m=2097153,t=1,p=1$" + validSalt + "$" + validKey, wantErr: ErrHashTooCostly},
		{name: "PHC m above custom MaxMemoryKB", hash: "$argon2id$v=19$m=513,t=1,p=1$" + validSalt + "$" + validKey, hasher: customMemHasher, wantErr: ErrHashTooCostly},
		{name: "PHC t above default MaxTime", hash: "$argon2id$v=19$m=64,t=33,p=1$" + validSalt + "$" + validKey, wantErr: ErrHashTooCostly},
		{name: "PHC p above default MaxThreads", hash: "$argon2id$v=19$m=1024,t=1,p=65$" + validSalt + "$" + validKey, wantErr: ErrHashTooCostly},
		{name: "PHC leading zero in m", hash: "$argon2id$v=19$m=064,t=1,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC leading zero in t", hash: "$argon2id$v=19$m=64,t=01,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC leading zero in p", hash: "$argon2id$v=19$m=64,t=1,p=01$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC leading zero m=00", hash: "$argon2id$v=19$m=00,t=1,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC non-numeric m", hash: "$argon2id$v=19$m=abc,t=1,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC non-numeric t", hash: "$argon2id$v=19$m=64,t=abc,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC non-numeric p", hash: "$argon2id$v=19$m=64,t=1,p=abc$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC negative m", hash: "$argon2id$v=19$m=-64,t=1,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC negative t", hash: "$argon2id$v=19$m=64,t=-1,p=1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC negative p", hash: "$argon2id$v=19$m=64,t=1,p=-1$" + validSalt + "$" + validKey, wantErr: ErrInvalidHash},

		// PHC salt and hash encoding bounds, padding, and CR/LF.
		{name: "PHC empty salt", hash: "$argon2id$v=19$m=64,t=1,p=1$$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC short salt 7 bytes", hash: "$argon2id$v=19$m=64,t=1,p=1$" + shortSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC oversized salt 65 bytes", hash: "$argon2id$v=19$m=64,t=1,p=1$" + longSalt + "$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC padded salt =", hash: "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ=$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC padded salt ==", hash: "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbA==$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC salt with CR", hash: "$argon2id$v=19$m=64,t=1,p=1$c29tZXN\rhbHQ$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC salt with LF", hash: "$argon2id$v=19$m=64,t=1,p=1$c29tZXN\nhbHQ$" + validKey, wantErr: ErrInvalidHash},
		{name: "PHC empty hash", hash: "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$", wantErr: ErrInvalidHash},
		{name: "PHC short hash 15 bytes", hash: "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + shortKey, wantErr: ErrInvalidHash},
		{name: "PHC oversized hash 65 bytes", hash: "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + longKey, wantErr: ErrInvalidHash},
		{name: "PHC padded hash =", hash: "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validKey + "=", wantErr: ErrInvalidHash},
		{name: "PHC padded hash ==", hash: "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + key16 + "==", wantErr: ErrInvalidHash},
		{name: "PHC hash with CR", hash: "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$CTFhFdXPJO1aFaMa\rO6Mm5c8y7cJHAph8ArZWb2GRPPc", wantErr: ErrInvalidHash},
		{name: "PHC hash with LF", hash: "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$CTFhFdXPJO1aFaMa\nO6Mm5c8y7cJHAph8ArZWb2GRPPc", wantErr: ErrInvalidHash},
		{name: "PHC hash trailing CRLF", hash: "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validKey + "\r\n", wantErr: ErrInvalidHash},

		// Malformed legacy v0.1 hashes.
		{name: "legacy argon2i", hash: "argon2i$19$65536$3$2$" + legacySalt + "$" + legacyKey, wantErr: ErrUnsupportedHash},
		{name: "legacy argon2d", hash: "argon2d$19$65536$3$2$" + legacySalt + "$" + legacyKey, wantErr: ErrUnsupportedHash},
		{name: "legacy wrong prefix", hash: "argon2$19$65536$3$2$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy too few segments", hash: "argon2id$19$65536$3$2$" + legacySalt, wantErr: ErrInvalidHash},
		{name: "legacy too many segments", hash: "argon2id$19$65536$3$2$" + legacySalt + "$" + legacyKey + "$extra", wantErr: ErrInvalidHash},
		{name: "legacy version 16", hash: "argon2id$16$65536$3$2$" + legacySalt + "$" + legacyKey, wantErr: ErrIncompatibleVersion},
		{name: "legacy leading zero version", hash: "argon2id$019$65536$3$2$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy t=0", hash: "argon2id$19$65536$0$2$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy p=0", hash: "argon2id$19$65536$3$0$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy p=256", hash: "argon2id$19$65536$3$256$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy m below 8*p", hash: "argon2id$19$15$1$2$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy m above default limit", hash: "argon2id$19$2097153$1$1$" + legacySalt + "$" + legacyKey, wantErr: ErrHashTooCostly},
		{name: "legacy m above custom limit", hash: "argon2id$19$513$1$1$" + legacySalt + "$" + legacyKey, hasher: customMemHasher, wantErr: ErrHashTooCostly},
		{name: "legacy leading zero m", hash: "argon2id$19$065536$3$2$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy leading zero t", hash: "argon2id$19$65536$03$2$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy leading zero p", hash: "argon2id$19$65536$3$02$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy non-numeric m", hash: "argon2id$19$abc$3$2$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy negative t", hash: "argon2id$19$65536$-3$2$" + legacySalt + "$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy empty salt", hash: "argon2id$19$65536$3$2$$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy padded salt", hash: "argon2id$19$65536$3$2$c29tZXNhbHQ=$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy salt with CR", hash: "argon2id$19$65536$3$2$6pAg+fVI2vB\r9uenAuOTK0A$" + legacyKey, wantErr: ErrInvalidHash},
		{name: "legacy empty hash", hash: "argon2id$19$65536$3$2$" + legacySalt + "$", wantErr: ErrInvalidHash},
		{name: "legacy padded hash", hash: "argon2id$19$65536$3$2$" + legacySalt + "$" + legacyKey + "=", wantErr: ErrInvalidHash},
		{name: "legacy hash with LF", hash: "argon2id$19$65536$3$2$" + legacySalt + "$VPg50e+vxRnvQ8dI\nFSg1HFNYHYcxEW+Dx47O6vipImU", wantErr: ErrInvalidHash},

		// Bcrypt rejected by default, and malformed / costly bcrypt with AcceptBcrypt: true.
		{name: "bcrypt rejected when AcceptBcrypt is false", hash: validBcrypt, wantErr: ErrUnsupportedHash},
		{name: "bcrypt cost 03", hash: "$2a$03$" + bcryptSalt + bcryptDigest, hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt cost 00", hash: "$2b$00$" + bcryptSalt + bcryptDigest, hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt non-numeric cost", hash: "$2a$xx$" + bcryptSalt + bcryptDigest, hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt negative cost", hash: "$2y$-1$" + bcryptSalt + bcryptDigest, hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt missing dollar after cost", hash: "$2a$10x" + bcryptSalt + bcryptDigest, hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt too short 59 chars", hash: validBcrypt[:59], hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt too long 61 chars", hash: validBcrypt + "A", hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt prefix only", hash: "$2a$10$", hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt padding = in digest", hash: "$2a$10$" + bcryptSalt + bcryptDigest[:30] + "=", hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt LF in digest", hash: "$2a$10$" + bcryptSalt + bcryptDigest[:30] + "\n", hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt CR in salt", hash: "$2a$10$\r" + bcryptSalt[1:] + bcryptDigest, hasher: bcryptHasher, wantErr: ErrInvalidHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt cost 31 exceeds MaxBcryptCost", hash: "$2a$31$" + bcryptSalt + bcryptDigest, hasher: bcryptHasher, wantErr: ErrHashTooCostly, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt cost 17 exceeds MaxBcryptCost", hash: "$2b$17$" + bcryptSalt + bcryptDigest, hasher: bcryptHasher, wantErr: ErrHashTooCostly, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt unsupported $2$ prefix", hash: "$2$10$" + bcryptSalt + bcryptDigest, hasher: bcryptHasher, wantErr: ErrUnsupportedHash, wantCostErr: ErrUnsupportedHash},
		{name: "bcrypt unsupported $2x$ prefix", hash: "$2x$10$" + bcryptSalt + bcryptDigest, hasher: bcryptHasher, wantErr: ErrUnsupportedHash, wantCostErr: ErrUnsupportedHash},
	}
}

func assertNoPanic(t *testing.T, op string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s panicked: %v", op, r)
		}
	}()
	fn()
}

func TestMalformedTable(t *testing.T) {
	for _, tc := range malformedTableCases() {
		t.Run(tc.name, func(t *testing.T) {
			wantCostErr := tc.wantErr
			if tc.wantCostErr != nil {
				wantCostErr = tc.wantCostErr
			}

			if tc.hasher == nil {
				assertNoPanic(t, "Check", func() {
					if err := Check(tc.hash, "password"); !errors.Is(err, tc.wantErr) {
						t.Errorf("Check() err = %v, want %v", err, tc.wantErr)
					}
				})
				assertNoPanic(t, "Cost", func() {
					if _, _, _, err := Cost(tc.hash); !errors.Is(err, wantCostErr) {
						t.Errorf("Cost() err = %v, want %v", err, wantCostErr)
					}
				})
				assertNoPanic(t, "NeedsRehash", func() {
					if _, err := NeedsRehash(tc.hash, RecommendedTime, RecommendedMemory); !errors.Is(err, tc.wantErr) {
						t.Errorf("NeedsRehash() err = %v, want %v", err, tc.wantErr)
					}
				})
				assertNoPanic(t, "CompareHashAndPassword", func() {
					if err := CompareHashAndPassword([]byte(tc.hash), []byte("password")); !errors.Is(err, tc.wantErr) {
						t.Errorf("CompareHashAndPassword() err = %v, want %v", err, tc.wantErr)
					}
				})
			}

			h := tc.hasher
			if h == nil {
				h = &Hasher{}
			}
			assertNoPanic(t, "Hasher.Check", func() {
				if err := h.Check(tc.hash, "password"); !errors.Is(err, tc.wantErr) {
					t.Errorf("Hasher.Check() err = %v, want %v", err, tc.wantErr)
				}
			})
			assertNoPanic(t, "Hasher.Cost", func() {
				if _, _, _, err := h.Cost(tc.hash); !errors.Is(err, wantCostErr) {
					t.Errorf("Hasher.Cost() err = %v, want %v", err, wantCostErr)
				}
			})
			assertNoPanic(t, "Hasher.NeedsRehash", func() {
				if _, err := h.NeedsRehash(tc.hash); !errors.Is(err, tc.wantErr) {
					t.Errorf("Hasher.NeedsRehash() err = %v, want %v", err, tc.wantErr)
				}
			})
		})
	}
}
