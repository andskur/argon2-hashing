package argon2

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"reflect"
	"strings"
	"testing"
)

// Tests

func TestCompareHashAndPassword(t *testing.T) {
	type args struct {
		hash     []byte
		password []byte
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "valid hash password couple",
			args: args{
				hash:     []byte("argon2id$19$65536$3$2$6pAg+fVI2vB9uenAuOTK0A$VPg50e+vxRnvQ8dIFSg1HFNYHYcxEW+Dx47O6vipImU"),
				password: []byte("qwerty123"),
			},
			wantErr: false,
		},
		{
			name: "valid phc hash password couple",
			args: args{
				hash:     []byte("$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"),
				password: []byte("password"),
			},
			wantErr: false,
		},
		{
			name: "invalid hash password couple",
			args: args{
				hash:     []byte("argon2id$19$65536$3$2$6pAg+fVI6vB9uynAuOTK0B$VPg50e+vxRnvQ9dIFSg1HFNYHYcxEW+Dx47O6vipImU"),
				password: []byte("qwerty123"),
			},
			wantErr: true,
		},
		{
			name: "invalid hash",
			args: args{
				hash:     []byte("dwiehduwehc8wh"),
				password: []byte("qwerty123"),
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := CompareHashAndPassword(tt.args.hash, tt.args.password); (err != nil) != tt.wantErr {
				t.Errorf("CompareHashAndPassword() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestGenerateFromPassword(t *testing.T) {
	validTests := []struct {
		name     string
		password []byte
		p        *Params
	}{
		{
			name:     "valid params",
			password: []byte("qwerty123"),
			p:        &Params{Memory: 32 * 1024, Iterations: 2, Parallelism: 2, SaltLength: 16, KeyLength: 32},
		},
		{
			name:     "minimum valid params values with 16-byte key",
			password: []byte("qwerty123"),
			p:        &Params{Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 8, KeyLength: 16},
		},
		{
			name:     "another valid params values",
			password: []byte("qwerty123"),
			p:        &Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 4, SaltLength: 32, KeyLength: 64},
		},
		{
			name:     "maximum valid SaltLength 48",
			password: []byte("qwerty123"),
			p:        &Params{Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 48, KeyLength: 32},
		},
	}
	for _, tt := range validTests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := GenerateFromPassword(tt.password, tt.p)
			if err != nil {
				t.Fatalf("GenerateFromPassword() error = %v", err)
			}
			hashStr := string(got)
			wantPrefix := fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$", tt.p.Memory, tt.p.Iterations, tt.p.Parallelism)
			if !strings.HasPrefix(hashStr, wantPrefix) {
				t.Fatalf("GenerateFromPassword() = %q, want prefix %q", hashStr, wantPrefix)
			}
			parts := strings.Split(hashStr, "$")
			if len(parts) != 6 {
				t.Fatalf("GenerateFromPassword() = %q, got %d segments, want 6", hashStr, len(parts))
			}
			if strings.Contains(parts[4], "=") || strings.Contains(parts[5], "=") {
				t.Fatalf("GenerateFromPassword() = %q, salt or key contains base64 padding", hashStr)
			}
			if err := Check(hashStr, string(tt.password)); err != nil {
				t.Errorf("Check() error = %v", err)
			}
			if err := Check(hashStr, string(tt.password)+"x"); !errors.Is(err, ErrMismatchedHashAndPassword) {
				t.Errorf("Check(wrong) error = %v, want ErrMismatchedHashAndPassword", err)
			}
			if err := CompareHashAndPassword(got, tt.password); err != nil {
				t.Errorf("CompareHashAndPassword() error = %v", err)
			}
			if err := CompareHashAndPassword(got, []byte("wrong")); !errors.Is(err, ErrMismatchedHashAndPassword) {
				t.Errorf("CompareHashAndPassword(wrong) error = %v, want ErrMismatchedHashAndPassword", err)
			}
		})
	}

	errorTests := []struct {
		name    string
		p       *Params
		wantErr error
	}{
		{
			name:    "nil params",
			p:       nil,
			wantErr: ErrInvalidParams,
		},
		{
			name:    "invalid Memory",
			p:       &Params{Memory: 4 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 16, KeyLength: 32},
			wantErr: ErrInvalidParams,
		},
		{
			name:    "invalid Iterations",
			p:       &Params{Memory: 64 * 1024, Iterations: 0, Parallelism: 2, SaltLength: 16, KeyLength: 32},
			wantErr: ErrInvalidParams,
		},
		{
			name:    "invalid Parallelism",
			p:       &Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 0, SaltLength: 16, KeyLength: 32},
			wantErr: ErrInvalidParams,
		},
		{
			name:    "invalid SaltLength below min",
			p:       &Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 4, KeyLength: 32},
			wantErr: ErrInvalidParams,
		},
		{
			name:    "invalid SaltLength above write max (49)",
			p:       &Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 49, KeyLength: 32},
			wantErr: ErrInvalidParams,
		},
		{
			name:    "invalid SaltLength above max (65)",
			p:       &Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 65, KeyLength: 32},
			wantErr: ErrInvalidParams,
		},
		{
			name:    "invalid KeyLength below min",
			p:       &Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 16, KeyLength: 8},
			wantErr: ErrInvalidParams,
		},
		{
			name:    "invalid KeyLength above max",
			p:       &Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 16, KeyLength: 65},
			wantErr: ErrInvalidParams,
		},
		{
			name:    "Memory above limit",
			p:       &Params{Memory: 2*1024*1024 + 1, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
			wantErr: ErrHashTooCostly,
		},
		{
			name:    "Iterations above limit",
			p:       &Params{Memory: 8 * 1024, Iterations: 33, Parallelism: 1, SaltLength: 16, KeyLength: 32},
			wantErr: ErrHashTooCostly,
		},
		{
			name:    "Parallelism above limit",
			p:       &Params{Memory: 8 * 1024, Iterations: 1, Parallelism: 65, SaltLength: 16, KeyLength: 32},
			wantErr: ErrHashTooCostly,
		},
	}

	origReader := rand.Reader
	t.Cleanup(func() {
		rand.Reader = origReader
	})

	for _, tt := range errorTests {
		t.Run(tt.name, func(t *testing.T) {
			rr := &recordingReader{}
			rand.Reader = rr
			_, err := GenerateFromPassword([]byte("qwerty123"), tt.p)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("GenerateFromPassword() error = %v, want %v", err, tt.wantErr)
			}
			if rr.called {
				t.Errorf("rand.Reader was called before parameter validation failed")
			}
		})
	}
}

func TestGenerateRandomBytes(t *testing.T) {
	type args struct {
		n uint32
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
		wantLen int
	}{
		{
			name:    "length 1",
			args:    args{1},
			wantErr: false,
			wantLen: 1,
		},
		{
			name:    "length 8",
			args:    args{8},
			wantErr: false,
			wantLen: 8,
		},
		{
			name:    "length 16",
			args:    args{16},
			wantErr: false,
			wantLen: 16,
		},
		{
			name:    "length 32",
			args:    args{32},
			wantErr: false,
			wantLen: 32,
		},
		{
			name:    "length 128",
			args:    args{128},
			wantErr: false,
			wantLen: 128,
		},
		{
			name:    "length 512",
			args:    args{512},
			wantErr: false,
			wantLen: 512,
		},
		{
			name:    "length 2048",
			args:    args{2048},
			wantErr: false,
			wantLen: 2048,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := GenerateRandomBytes(tt.args.n)
			if (err != nil) != tt.wantErr {
				t.Errorf("GenerateRandomBytes() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if len(got) != tt.wantLen {
				t.Errorf("GenerateRandomBytes() got len = %d, want len %d", len(got), tt.wantLen)
			}
		})
	}
}

func TestParams_Check(t *testing.T) {
	type fields struct {
		Memory      uint32
		Iterations  uint32
		Parallelism uint8
		SaltLength  uint32
		KeyLength   uint32
	}
	tests := []struct {
		name    string
		fields  fields
		wantErr bool
	}{
		{
			name:    "minimum values",
			fields:  fields{Memory: 8 * 1024, Iterations: 1, Parallelism: 1, SaltLength: 8, KeyLength: 16},
			wantErr: false,
		},
		{
			name:    "valid values",
			fields:  fields{Memory: 32 * 1024, Iterations: 2, Parallelism: 2, SaltLength: 16, KeyLength: 32},
			wantErr: false,
		},
		{
			name:    "valid values 2",
			fields:  fields{Memory: 64 * 1024, Iterations: 3, Parallelism: 4, SaltLength: 32, KeyLength: 64},
			wantErr: false,
		},
		{
			name:    "valid values 3",
			fields:  fields{Memory: 256 * 1024, Iterations: 4, Parallelism: 8, SaltLength: 64, KeyLength: 128},
			wantErr: false,
		},
		{
			name:    "invalid Memory",
			fields:  fields{Memory: 4 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 16, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "invalid Iterations",
			fields:  fields{Memory: 64 * 1024, Iterations: 0, Parallelism: 2, SaltLength: 16, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "invalid Parallelism",
			fields:  fields{Memory: 64 * 1024, Iterations: 3, Parallelism: 0, SaltLength: 16, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "invalid SaltLength",
			fields:  fields{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 4, KeyLength: 32},
			wantErr: true,
		},
		{
			name:    "invalid KeyLength",
			fields:  fields{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 16, KeyLength: 8},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Params{
				Memory:      tt.fields.Memory,
				Iterations:  tt.fields.Iterations,
				Parallelism: tt.fields.Parallelism,
				SaltLength:  tt.fields.SaltLength,
				KeyLength:   tt.fields.KeyLength,
			}
			if err := p.Check(); (err != nil) != tt.wantErr {
				t.Errorf("Check() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestParseArgon2HashLegacy(t *testing.T) {
	limits, err := resolveLimits(Limits{})
	if err != nil {
		t.Fatalf("resolveLimits() error = %v", err)
	}

	tests := []struct {
		name     string
		encoded  []byte
		wantMem  uint32
		wantTime uint32
		wantThr  uint8
		wantSalt []byte
		wantHash []byte
		wantErr  bool
	}{
		{
			name:     "valid hash",
			encoded:  []byte("argon2id$19$65536$3$2$y9Mjl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTrq20pFW/Fck"),
			wantMem:  65536,
			wantTime: 3,
			wantThr:  2,
			wantSalt: []byte{203, 211, 35, 151, 144, 169, 30, 2, 155, 70, 57, 104, 21, 158, 64, 130},
			wantHash: []byte{58, 225, 33, 111, 160, 166, 33, 224, 140, 11, 114, 113, 221, 24, 9, 22, 135, 148, 75, 10, 59, 75, 211, 147, 174, 173, 180, 164, 85, 191, 21, 201},
		},
		{
			name:    "invalid hash length",
			encoded: []byte("argon2id$19$65536$3$2$y9Mjl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTdeawf43v43rxwxrq20pFW/Fck"),
			wantErr: true,
		},
		{
			name:    "invalid hash metadata",
			encoded: []byte("argon2id$19$655$36$3$2$y9M$jl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTrq20pFW/Fck"),
			wantErr: true,
		},
		{
			name:    "invalid argon2 version",
			encoded: []byte("argon2id$10$65536$3$2$y9Mjl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTrq20pFW/Fck"),
			wantErr: true,
		},
		{
			name:    "invalid memory",
			encoded: []byte("argon2id$19$dsa$dw4w$de3$y9Mjl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTrq20pFW/Fck"),
			wantErr: true,
		},
		{
			name:    "invalid iterations",
			encoded: []byte("argon2id$19$65536$a$2$y9Mjl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTrq20pFW/Fck"),
			wantErr: true,
		},
		{
			name:    "invalid parallelism",
			encoded: []byte("argon2id$19$65536$3$-2dsa1$y9Mjl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTrq20pFW/Fck"),
			wantErr: true,
		},
		{
			name:    "invalid salt length",
			encoded: []byte("argon2id$19$65536$3$0a$y9Mjl5CpHgKbRjloFZ5Agg$OuEhb6CmIeCMC3Jx3RgJFoeUSwo7S9OTrq20pFW/Fck"),
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := parseArgon2Hash(string(tt.encoded), limits)
			if (err != nil) != tt.wantErr {
				t.Errorf("parseArgon2Hash() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr {
				return
			}
			if !parsed.legacy {
				t.Errorf("parseArgon2Hash() legacy = false, want true")
			}
			if parsed.memoryKB != tt.wantMem || parsed.time != tt.wantTime || parsed.threads != tt.wantThr {
				t.Errorf("parseArgon2Hash() params = (%d, %d, %d), want (%d, %d, %d)",
					parsed.memoryKB, parsed.time, parsed.threads, tt.wantMem, tt.wantTime, tt.wantThr)
			}
			if !bytes.Equal(parsed.salt, tt.wantSalt) {
				t.Errorf("parseArgon2Hash() salt = %v, want %v", parsed.salt, tt.wantSalt)
			}
			if !reflect.DeepEqual(parsed.key, tt.wantHash) {
				t.Errorf("parseArgon2Hash() key = %v, want %v", parsed.key, tt.wantHash)
			}
		})
	}
}

// Examples

func ExampleGenerateFromPassword() {
	// e.g. r.PostFormValue("password")
	passwordFromForm := "qwerty123"

	// Generates a derived key with default params
	hash, err := GenerateFromPassword([]byte(passwordFromForm), DefaultParams)
	if err != nil {
		log.Fatal(err)
	}

	// Print the derived key: "$argon2id$v=19$m=65536,t=3,p=2$..."
	fmt.Printf("%s\n", hash)
}

func ExampleCompareHashAndPassword() {
	// e.g. r.PostFormValue("password")
	passwordFromForm := "qwerty123"

	// e.g. hash from database
	hash := "qwerty123"

	// Check password with a hash. Return an error if they don't match
	err := CompareHashAndPassword([]byte(hash), []byte(passwordFromForm))
	if err != nil {
		log.Fatal(err)
	}
	// Do something next
}
