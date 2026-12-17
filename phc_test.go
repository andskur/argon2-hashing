package argon2

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestEncodePHCRoundTrip(t *testing.T) {
	salt8 := []byte("12345678")
	salt64 := bytes.Repeat([]byte{0xab}, 64)
	key16 := bytes.Repeat([]byte{0x01}, 16)
	key32 := bytes.Repeat([]byte{0x02}, 32)
	key64 := bytes.Repeat([]byte{0x03}, 64)

	cases := []struct {
		name     string
		memoryKB uint32
		timeCost uint32
		threads  uint8
		pepperID string
		salt     []byte
		key      []byte
		wantPref string
	}{
		{
			name:     "standard unpeppered",
			memoryKB: 65536,
			timeCost: 3,
			threads:  4,
			salt:     salt8,
			key:      key32,
			wantPref: "$argon2id$v=19$m=65536,t=3,p=4$",
		},
		{
			name:     "with pepper id",
			memoryKB: 256,
			timeCost: 2,
			threads:  1,
			pepperID: "key-2026-01",
			salt:     salt8,
			key:      key32,
			wantPref: "$argon2id$v=19$m=256,t=2,p=1,pepper=key-2026-01$",
		},
		{
			name:     "max lengths unpadded",
			memoryKB: 64,
			timeCost: 1,
			threads:  1,
			salt:     salt64,
			key:      key64,
			wantPref: "$argon2id$v=19$m=64,t=1,p=1$",
		},
		{
			name:     "16-byte key unpadded",
			memoryKB: 64,
			timeCost: 1,
			threads:  2,
			salt:     salt8,
			key:      key16,
			wantPref: "$argon2id$v=19$m=64,t=1,p=2$",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded := encodePHC(tc.memoryKB, tc.timeCost, tc.threads, tc.pepperID, tc.salt, tc.key)
			if !strings.HasPrefix(encoded, tc.wantPref) {
				t.Fatalf("encodePHC() = %q, want prefix %q", encoded, tc.wantPref)
			}
			if strings.Contains(encoded, "=") {
				// Only parameter key=value pairs may contain '='; salt and hash must not.
				parts := strings.Split(encoded, "$")
				if len(parts) != 6 {
					t.Fatalf("encodePHC() segments = %d, want 6", len(parts))
				}
				if strings.Contains(parts[4], "=") || strings.Contains(parts[5], "=") {
					t.Fatalf("encodePHC() contains padding in salt or hash: %q", encoded)
				}
			}

			parsed, err := parseArgon2Hash(encoded, DefaultLimits)
			if err != nil {
				t.Fatalf("parseArgon2Hash() error = %v", err)
			}
			if parsed.legacy {
				t.Errorf("parsed.legacy = true, want false")
			}
			if parsed.memoryKB != tc.memoryKB || parsed.time != tc.timeCost || parsed.threads != tc.threads {
				t.Errorf("parsed params = (%d, %d, %d), want (%d, %d, %d)",
					parsed.memoryKB, parsed.time, parsed.threads, tc.memoryKB, tc.timeCost, tc.threads)
			}
			if parsed.pepperID != tc.pepperID {
				t.Errorf("parsed.pepperID = %q, want %q", parsed.pepperID, tc.pepperID)
			}
			if !bytes.Equal(parsed.salt, tc.salt) {
				t.Errorf("parsed.salt = %x, want %x", parsed.salt, tc.salt)
			}
			if !bytes.Equal(parsed.key, tc.key) {
				t.Errorf("parsed.key = %x, want %x", parsed.key, tc.key)
			}
		})
	}
}

func TestParseArgon2HashPHCValid(t *testing.T) {
	salt8 := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 8))
	salt64 := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 64))
	key16 := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 16))
	key64 := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, 64))

	cases := []struct {
		name     string
		hash     string
		wantMem  uint32
		wantTime uint32
		wantThr  uint8
		wantPep  string
	}{
		{
			name:     "min salt and min read key",
			hash:     "$argon2id$v=19$m=8,t=1,p=1$" + salt8 + "$" + key16,
			wantMem:  8,
			wantTime: 1,
			wantThr:  1,
		},
		{
			name:     "max salt and max key",
			hash:     "$argon2id$v=19$m=512,t=32,p=64$" + salt64 + "$" + key64,
			wantMem:  512,
			wantTime: 32,
			wantThr:  64,
		},
		{
			name:     "max memory limit 2 GiB",
			hash:     "$argon2id$v=19$m=2097152,t=1,p=1$" + salt8 + "$" + key16,
			wantMem:  2097152,
			wantTime: 1,
			wantThr:  1,
		},
		{
			name:     "1-char pepper ID",
			hash:     "$argon2id$v=19$m=64,t=1,p=1,pepper=a$" + salt8 + "$" + key16,
			wantMem:  64,
			wantTime: 1,
			wantThr:  1,
			wantPep:  "a",
		},
		{
			name:     "16-char pepper ID with digits and hyphens",
			hash:     "$argon2id$v=19$m=64,t=1,p=1,pepper=k-0123456789abcd$" + salt8 + "$" + key16,
			wantMem:  64,
			wantTime: 1,
			wantThr:  1,
			wantPep:  "k-0123456789abcd",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseArgon2Hash(tc.hash, DefaultLimits)
			if err != nil {
				t.Fatalf("parseArgon2Hash() error = %v", err)
			}
			if got.legacy {
				t.Errorf("got.legacy = true, want false")
			}
			if got.memoryKB != tc.wantMem || got.time != tc.wantTime || got.threads != tc.wantThr || got.pepperID != tc.wantPep {
				t.Errorf("got = (m=%d, t=%d, p=%d, pepper=%q), want (m=%d, t=%d, p=%d, pepper=%q)",
					got.memoryKB, got.time, got.threads, got.pepperID,
					tc.wantMem, tc.wantTime, tc.wantThr, tc.wantPep)
			}
		})
	}
}

type phcTestCase struct {
	name    string
	hash    string
	limits  Limits
	wantErr error
}

func phcMalformedCases() []phcTestCase {
	validSalt := "c29tZXNhbHQ"
	validKey := "CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"
	shortSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 7))
	longSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	shortKey := base64.RawStdEncoding.EncodeToString(make([]byte, 15))
	longKey := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	key16 := base64.RawStdEncoding.EncodeToString(make([]byte, 16))

	return []phcTestCase{
		{"empty string", "", DefaultLimits, ErrInvalidHash},
		{"600-char PHC string", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + strings.Repeat("A", 600), DefaultLimits, ErrHashTooCostly},
		{"600-char garbage string", strings.Repeat("x", 600), DefaultLimits, ErrHashTooCostly},
		{"custom MaxHashLen exceeded", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validKey, Limits{MaxMemoryKB: 2048, MaxTime: 32, MaxThreads: 64, MaxHashLen: 40}, ErrHashTooCostly},
		{"wrong prefix plain", "not-a-hash", DefaultLimits, ErrInvalidHash},
		{"dollar only", "$", DefaultLimits, ErrInvalidHash},
		{"dollar foo without second dollar", "$foo", DefaultLimits, ErrInvalidHash},
		{"double dollar empty alg", "$$v=19$m=64,t=1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"truncated $argon2id", "$argon2id", DefaultLimits, ErrInvalidHash},
		{"wrong prefix $scrypt$", "$scrypt$ln=16384,r=8,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrUnsupportedHash},
		{"wrong prefix $pbkdf2-sha256$", "$pbkdf2-sha256$i=10000$" + validSalt + "$" + validKey, DefaultLimits, ErrUnsupportedHash},
		{"argon2i", "$argon2i$v=19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrUnsupportedHash},
		{"argon2d", "$argon2d$v=19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrUnsupportedHash},
		{"missing v= means v16", "$argon2id$m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrIncompatibleVersion},
		{"version 16", "$argon2id$v=16$m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrIncompatibleVersion},
		{"version 0", "$argon2id$v=0$m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrIncompatibleVersion},
		{"version 20", "$argon2id$v=20$m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrIncompatibleVersion},
		{"missing v= key", "$argon2id$19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"empty v=", "$argon2id$v=$m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"leading zero in v", "$argon2id$v=019$m=256,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"non-numeric v", "$argon2id$v=x$m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"negative v", "$argon2id$v=-19$m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"too few segments", "$argon2id$v=19$m=65536,t=2,p=1$" + validSalt, DefaultLimits, ErrInvalidHash},
		{"too many segments", "$argon2id$v=19$m=65536,t=2,p=1$" + validSalt + "$" + validKey + "$extra", DefaultLimits, ErrInvalidHash},
		{"keyid param at end", "$argon2id$v=19$m=65536,t=2,p=1,keyid=abc$" + validSalt + "$" + validKey, DefaultLimits, ErrUnsupportedHash},
		{"keyid param first", "$argon2id$v=19$keyid=abc,m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrUnsupportedHash},
		{"data param at end", "$argon2id$v=19$m=65536,t=2,p=1,data=abc$" + validSalt + "$" + validKey, DefaultLimits, ErrUnsupportedHash},
		{"data param first", "$argon2id$v=19$data=abc,m=65536,t=2,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrUnsupportedHash},
		{"extra parameter unknown", "$argon2id$v=19$m=65536,t=2,p=1,foo=bar$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"extra parameter after pepper", "$argon2id$v=19$m=65536,t=2,p=1,pepper=k1,foo=bar$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"trailing comma in params", "$argon2id$v=19$m=65536,t=2,p=1,$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"missing p param", "$argon2id$v=19$m=65536,t=2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"wrong param order t,m,p", "$argon2id$v=19$t=2,m=65536,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"wrong param order m,p,t", "$argon2id$v=19$m=65536,p=1,t=2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"wrong param order pepper before p", "$argon2id$v=19$m=65536,t=2,pepper=k1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"t=0", "$argon2id$v=19$m=64,t=0,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"p=0", "$argon2id$v=19$m=64,t=1,p=0$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"p=256 uint8 overflow", "$argon2id$v=19$m=65536,t=1,p=256$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"m=0 below 8*p", "$argon2id$v=19$m=0,t=1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"m=7 below 8*p for p=1", "$argon2id$v=19$m=7,t=1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"m=15 below 8*p for p=2", "$argon2id$v=19$m=15,t=1,p=2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"m above default limit", "$argon2id$v=19$m=2097153,t=1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrHashTooCostly},
		{"m above custom limit", "$argon2id$v=19$m=513,t=1,p=1$" + validSalt + "$" + validKey, Limits{MaxMemoryKB: 512, MaxTime: 32, MaxThreads: 64, MaxHashLen: 512}, ErrHashTooCostly},
		{"t above default limit", "$argon2id$v=19$m=64,t=33,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrHashTooCostly},
		{"p above default limit", "$argon2id$v=19$m=1024,t=1,p=65$" + validSalt + "$" + validKey, DefaultLimits, ErrHashTooCostly},
		{"leading zero in m", "$argon2id$v=19$m=064,t=1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"leading zero in t", "$argon2id$v=19$m=64,t=01,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"leading zero in p", "$argon2id$v=19$m=64,t=1,p=01$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"leading zero m=00", "$argon2id$v=19$m=00,t=1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"non-numeric m", "$argon2id$v=19$m=abc,t=1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"non-numeric t", "$argon2id$v=19$m=64,t=abc,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"non-numeric p", "$argon2id$v=19$m=64,t=1,p=abc$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"negative m", "$argon2id$v=19$m=-64,t=1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"negative t", "$argon2id$v=19$m=64,t=-1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"negative p", "$argon2id$v=19$m=64,t=1,p=-1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"plus sign in m", "$argon2id$v=19$m=+64,t=1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"uint32 overflow in m", "$argon2id$v=19$m=4294967296,t=1,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"uint32 overflow in t", "$argon2id$v=19$m=64,t=4294967296,p=1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"empty pepper", "$argon2id$v=19$m=64,t=1,p=1,pepper=$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"uppercase pepper", "$argon2id$v=19$m=64,t=1,p=1,pepper=K1$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"pepper too long", "$argon2id$v=19$m=64,t=1,p=1,pepper=12345678901234567$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"empty salt", "$argon2id$v=19$m=64,t=1,p=1$$" + validKey, DefaultLimits, ErrInvalidHash},
		{"short salt 7 bytes", "$argon2id$v=19$m=64,t=1,p=1$" + shortSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"oversized salt 65 bytes", "$argon2id$v=19$m=64,t=1,p=1$" + longSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"padded salt single =", "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ=$" + validKey, DefaultLimits, ErrInvalidHash},
		{"padded salt double ==", "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbA==$" + validKey, DefaultLimits, ErrInvalidHash},
		{"salt with LF", "$argon2id$v=19$m=64,t=1,p=1$c29tZXN\nhbHQ$" + validKey, DefaultLimits, ErrInvalidHash},
		{"salt with CR", "$argon2id$v=19$m=64,t=1,p=1$c29tZXN\rhbHQ$" + validKey, DefaultLimits, ErrInvalidHash},
		{"salt with space", "$argon2id$v=19$m=64,t=1,p=1$c29tZXN hbHQ$" + validKey, DefaultLimits, ErrInvalidHash},
		{"salt non-canonical trailing bits", "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHR$" + validKey, DefaultLimits, ErrInvalidHash},
		{"empty hash", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$", DefaultLimits, ErrInvalidHash},
		{"short hash 15 bytes", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + shortKey, DefaultLimits, ErrInvalidHash},
		{"oversized hash 65 bytes", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + longKey, DefaultLimits, ErrInvalidHash},
		{"padded hash single =", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validKey + "=", DefaultLimits, ErrInvalidHash},
		{"padded hash double ==", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + key16 + "==", DefaultLimits, ErrInvalidHash},
		{"hash with CR", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$CTFhFdXPJO1aFaMa\rO6Mm5c8y7cJHAph8ArZWb2GRPPc", DefaultLimits, ErrInvalidHash},
		{"hash with LF", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$CTFhFdXPJO1aFaMa\nO6Mm5c8y7cJHAph8ArZWb2GRPPc", DefaultLimits, ErrInvalidHash},
		{"hash with CRLF suffix", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$" + validKey + "\r\n", DefaultLimits, ErrInvalidHash},
		{"hash with space", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$CTFhFdXPJO1aFaMa O6Mm5c8y7cJHAph8ArZWb2GRPPc", DefaultLimits, ErrInvalidHash},
		{"hash urlsafe base64 char", "$argon2id$v=19$m=64,t=1,p=1$" + validSalt + "$CTFhFdXPJO1aFaMa-6Mm5c8y7cJHAph8ArZWb2GRPPc", DefaultLimits, ErrInvalidHash},
	}
}

func legacyMalformedCases() []phcTestCase {
	validSalt := "6pAg+fVI2vB9uenAuOTK0A"
	validKey := "VPg50e+vxRnvQ8dIFSg1HFNYHYcxEW+Dx47O6vipImU"
	shortSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 7))
	longSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	shortKey := base64.RawStdEncoding.EncodeToString(make([]byte, 15))
	longKey := base64.RawStdEncoding.EncodeToString(make([]byte, 65))

	return []phcTestCase{
		{"legacy argon2i unsupported", "argon2i$19$65536$3$2$" + validSalt + "$" + validKey, DefaultLimits, ErrUnsupportedHash},
		{"legacy argon2d unsupported", "argon2d$19$65536$3$2$" + validSalt + "$" + validKey, DefaultLimits, ErrUnsupportedHash},
		{"legacy wrong prefix", "argon2$19$65536$3$2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy too few segments", "argon2id$19$65536$3$2$" + validSalt, DefaultLimits, ErrInvalidHash},
		{"legacy too many segments", "argon2id$19$65536$3$2$" + validSalt + "$" + validKey + "$extra", DefaultLimits, ErrInvalidHash},
		{"legacy 600-char string", "argon2id$19$65536$3$2$" + validSalt + "$" + strings.Repeat("A", 600), DefaultLimits, ErrHashTooCostly},
		{"legacy wrong version 16", "argon2id$16$65536$3$2$" + validSalt + "$" + validKey, DefaultLimits, ErrIncompatibleVersion},
		{"legacy wrong version 0", "argon2id$0$65536$3$2$" + validSalt + "$" + validKey, DefaultLimits, ErrIncompatibleVersion},
		{"legacy leading zero version", "argon2id$019$65536$3$2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy non-numeric version", "argon2id$abc$65536$3$2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy negative version", "argon2id$-19$65536$3$2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy t=0", "argon2id$19$65536$0$2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy p=0", "argon2id$19$65536$3$0$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy p=256", "argon2id$19$65536$3$256$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy m below 8*p", "argon2id$19$15$1$2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy m above limit", "argon2id$19$2097153$1$1$" + validSalt + "$" + validKey, DefaultLimits, ErrHashTooCostly},
		{"legacy t above limit", "argon2id$19$64$33$1$" + validSalt + "$" + validKey, DefaultLimits, ErrHashTooCostly},
		{"legacy p above limit", "argon2id$19$1024$1$65$" + validSalt + "$" + validKey, DefaultLimits, ErrHashTooCostly},
		{"legacy leading zero m", "argon2id$19$065536$3$2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy leading zero t", "argon2id$19$65536$03$2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy leading zero p", "argon2id$19$65536$3$02$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy negative m", "argon2id$19$-65536$3$2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy non-numeric t", "argon2id$19$65536$three$2$" + validSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy empty salt", "argon2id$19$65536$3$2$$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy short salt", "argon2id$19$65536$3$2$" + shortSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy oversized salt", "argon2id$19$65536$3$2$" + longSalt + "$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy padded salt", "argon2id$19$65536$3$2$c29tZXNhbHQ=$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy salt with LF", "argon2id$19$65536$3$2$6pAg+fVI2vB\n9uenAuOTK0A$" + validKey, DefaultLimits, ErrInvalidHash},
		{"legacy empty hash", "argon2id$19$65536$3$2$" + validSalt + "$", DefaultLimits, ErrInvalidHash},
		{"legacy short hash", "argon2id$19$65536$3$2$" + validSalt + "$" + shortKey, DefaultLimits, ErrInvalidHash},
		{"legacy oversized hash", "argon2id$19$65536$3$2$" + validSalt + "$" + longKey, DefaultLimits, ErrInvalidHash},
		{"legacy padded hash", "argon2id$19$65536$3$2$" + validSalt + "$" + validKey + "=", DefaultLimits, ErrInvalidHash},
		{"legacy hash with CR", "argon2id$19$65536$3$2$" + validSalt + "$VPg50e+vxRnvQ8dI\rFSg1HFNYHYcxEW+Dx47O6vipImU", DefaultLimits, ErrInvalidHash},
		{"legacy hash with CRLF", "argon2id$19$65536$3$2$" + validSalt + "$" + validKey + "\r\n", DefaultLimits, ErrInvalidHash},
	}
}

func TestPHCMalformedTable(t *testing.T) {
	all := append(phcMalformedCases(), legacyMalformedCases()...)
	for _, tc := range all {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseArgon2Hash(tc.hash, tc.limits); !errors.Is(err, tc.wantErr) {
				t.Errorf("parseArgon2Hash() err = %v, want %v", err, tc.wantErr)
			}

			h := &Hasher{Limits: tc.limits}
			if err := h.Check(tc.hash, "password"); !errors.Is(err, tc.wantErr) {
				t.Errorf("Hasher.Check() err = %v, want %v", err, tc.wantErr)
			}
			if _, err := h.NeedsRehash(tc.hash); !errors.Is(err, tc.wantErr) {
				t.Errorf("Hasher.NeedsRehash() err = %v, want %v", err, tc.wantErr)
			}
			if _, _, _, err := h.Cost(tc.hash); !errors.Is(err, tc.wantErr) {
				t.Errorf("Hasher.Cost() err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestLegacyHashesVerifyAndNeedsRehash(t *testing.T) {
	cases := []struct {
		name     string
		hash     string
		password string
		wantTime uint32
		wantMem  uint32
		wantThr  uint8
	}{
		{
			name:     "v0.1.3 readme vector",
			hash:     "argon2id$19$65536$3$2$6pAg+fVI2vB9uenAuOTK0A$VPg50e+vxRnvQ8dIFSg1HFNYHYcxEW+Dx47O6vipImU",
			password: "qwerty123",
			wantTime: 3,
			wantMem:  65536,
			wantThr:  2,
		},
		{
			name:     "v0.1.3 decodeHash vector",
			hash:     "argon2id$19$65536$3$2$y9Mjl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTrq20pFW/Fck",
			password: "",
			wantTime: 3,
			wantMem:  65536,
			wantThr:  2,
		},
	}

	var nilH *Hasher
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tm, mem, thr, err := nilH.Cost(tc.hash)
			if err != nil {
				t.Fatalf("Cost() error = %v", err)
			}
			if tm != tc.wantTime || mem != tc.wantMem || thr != tc.wantThr {
				t.Errorf("Cost() = (%d, %d, %d), want (%d, %d, %d)",
					tm, mem, thr, tc.wantTime, tc.wantMem, tc.wantThr)
			}

			// Even when cost parameters match exactly, legacy format must trigger NeedsRehash.
			matching := &Hasher{Time: tc.wantTime, MemoryKB: tc.wantMem, Threads: tc.wantThr, KeyLen: 32}
			rehash, err := matching.NeedsRehash(tc.hash)
			if err != nil {
				t.Fatalf("NeedsRehash() error = %v", err)
			}
			if !rehash {
				t.Errorf("NeedsRehash() on legacy hash = false, want true")
			}

			if tc.password != "" {
				if err := nilH.Check(tc.hash, tc.password); err != nil {
					t.Errorf("Check(match) = %v, want nil", err)
				}
				if err := nilH.Check(tc.hash, tc.password+"x"); !errors.Is(err, ErrMismatchedHashAndPassword) {
					t.Errorf("Check(mismatch) = %v, want ErrMismatchedHashAndPassword", err)
				}
				if err := CompareHashAndPassword([]byte(tc.hash), []byte(tc.password)); err != nil {
					t.Errorf("CompareHashAndPassword(match) = %v, want nil", err)
				}
				if err := CompareHashAndPassword([]byte(tc.hash), []byte("wrong")); !errors.Is(err, ErrMismatchedHashAndPassword) {
					t.Errorf("CompareHashAndPassword(mismatch) = %v, want ErrMismatchedHashAndPassword", err)
				}
			}
		})
	}
}

func TestCompareHashAndPasswordNoPanicOnMalformed(t *testing.T) {
	validSalt := "6pAg+fVI2vB9uenAuOTK0A"
	validKey := "VPg50e+vxRnvQ8dIFSg1HFNYHYcxEW+Dx47O6vipImU"

	panicInputs := []struct {
		name    string
		hash    string
		wantErr error
	}{
		{"v0.1.3 t=0 panic", "argon2id$19$65536$0$2$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"v0.1.3 p=0 panic", "argon2id$19$65536$3$0$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"v0.1.3 p=256 wrap panic", "argon2id$19$65536$3$256$" + validSalt + "$" + validKey, ErrInvalidHash},
		{"v0.1.3 empty hash panic", "argon2id$19$65536$3$2$" + validSalt + "$", ErrInvalidHash},
		{"v0.1.3 unbounded m DoS", "argon2id$19$4294967295$3$2$" + validSalt + "$" + validKey, ErrHashTooCostly},
		{"v0.1.3 oversized string", "argon2id$19$65536$3$2$" + validSalt + "$" + strings.Repeat("A", 600), ErrHashTooCostly},
		{"phc t=0", "$argon2id$v=19$m=65536,t=0,p=2$c29tZXNhbHQ$" + validKey, ErrInvalidHash},
		{"phc p=256", "$argon2id$v=19$m=65536,t=1,p=256$c29tZXNhbHQ$" + validKey, ErrInvalidHash},
	}

	limits, err := resolveLimits(Limits{})
	if err != nil {
		t.Fatalf("resolveLimits() error = %v", err)
	}

	for _, tc := range panicInputs {
		t.Run(tc.name, func(t *testing.T) {
			if err := CompareHashAndPassword([]byte(tc.hash), []byte("password")); !errors.Is(err, tc.wantErr) {
				t.Errorf("CompareHashAndPassword() err = %v, want %v", err, tc.wantErr)
			}
			if err := Check(tc.hash, "password"); !errors.Is(err, tc.wantErr) {
				t.Errorf("Check() err = %v, want %v", err, tc.wantErr)
			}
			if _, err := parseArgon2Hash(tc.hash, limits); !errors.Is(err, tc.wantErr) {
				t.Errorf("parseArgon2Hash() err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func FuzzCheck(f *testing.F) {
	for _, tc := range readErrorCases() {
		f.Add(tc.hash, "password")
	}
	for _, tc := range phcMalformedCases() {
		f.Add(tc.hash, "password")
	}
	for _, tc := range legacyMalformedCases() {
		f.Add(tc.hash, "password")
	}
	validSeeds := []string{
		"$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4",
		"$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc",
		"$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc",
		"$argon2id$v=19$m=64,t=1,p=1,pepper=k1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc",
		"argon2id$19$65536$3$2$6pAg+fVI2vB9uenAuOTK0A$VPg50e+vxRnvQ8dIFSg1HFNYHYcxEW+Dx47O6vipImU",
		"argon2id$19$65536$3$2$y9Mjl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTrq20pFW/Fck",
	}
	for _, seed := range validSeeds {
		f.Add(seed, "password")
	}

	lim := Limits{MaxMemoryKB: 1024, MaxTime: 2, MaxThreads: 4}
	h := &Hasher{Limits: lim}
	hBcrypt := &Hasher{AcceptBcrypt: true, Limits: lim}
	var defaultH *Hasher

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

		_, _ = defaultH.NeedsRehash(hash)
		tmDef, memDef, thrDef, errDef := defaultH.Cost(hash)
		if errDef == nil {
			if len(hash) > defaultMaxHashLen {
				t.Fatalf("default Cost() accepted hash of length %d > %d", len(hash), defaultMaxHashLen)
			}
			if tmDef < 1 || tmDef > defaultMaxTime {
				t.Fatalf("default Cost() time = %d out of [1, %d]", tmDef, defaultMaxTime)
			}
			if thrDef < 1 || thrDef > defaultMaxThreads {
				t.Fatalf("default Cost() threads = %d out of [1, %d]", thrDef, defaultMaxThreads)
			}
			if uint64(memDef) < 8*uint64(thrDef) || memDef > defaultMaxMemoryKB {
				t.Fatalf("default Cost() memory = %d out of [%d, %d]", memDef, 8*uint64(thrDef), defaultMaxMemoryKB)
			}
		}

		_ = hBcrypt.Check(hash, password)
		_, _ = hBcrypt.NeedsRehash(hash)
		_, _, _, _ = hBcrypt.Cost(hash)
	})
}
