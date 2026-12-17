package argon2

import (
	"errors"
	"testing"
	stdtime "time"

	xargon2 "golang.org/x/crypto/argon2"
)

func TestCalibrateInvalidParams(t *testing.T) {
	cases := []struct {
		name     string
		target   stdtime.Duration
		memoryKB uint32
		wantErr  error
	}{
		{"zero duration", 0, RecommendedMemory, ErrInvalidParams},
		{"negative duration", -100 * stdtime.Millisecond, RecommendedMemory, ErrInvalidParams},
		{"zero memory", 100 * stdtime.Millisecond, 0, ErrInvalidParams},
		{"memory below 8*RecommendedThreads", 100 * stdtime.Millisecond, 8*uint32(RecommendedThreads) - 1, ErrInvalidParams},
		{"invalid duration checked before costly memory", 0, defaultMaxMemoryKB + 1, ErrInvalidParams},
		{"memory above defaultMaxMemoryKB", 100 * stdtime.Millisecond, defaultMaxMemoryKB + 1, ErrHashTooCostly},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Calibrate(tc.target, tc.memoryKB)
			if got != 0 {
				t.Errorf("Calibrate(%v, %d) time = %d, want 0", tc.target, tc.memoryKB, got)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Calibrate(%v, %d) err = %v, want %v", tc.target, tc.memoryKB, err, tc.wantErr)
			}
		})
	}
}

func TestCalibrateTooShortTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping calibration timing test in short mode")
	}

	got, err := Calibrate(1*stdtime.Nanosecond, 1024)
	if got != 1 {
		t.Errorf("Calibrate(1ns, 1024) time = %d, want 1", got)
	}
	if !errors.Is(err, ErrCalibration) {
		t.Errorf("Calibrate(1ns, 1024) err = %v, want ErrCalibration", err)
	}
}

func measureSinglePass(memoryKB uint32) stdtime.Duration {
	_ = xargon2.IDKey(calibrationPassword, calibrationSalt, 1, memoryKB, RecommendedThreads, defaultKeyLen)
	start := stdtime.Now()
	_ = xargon2.IDKey(calibrationPassword, calibrationSalt, 1, memoryKB, RecommendedThreads, defaultKeyLen)
	return stdtime.Since(start)
}

func TestCalibrateReasonableTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping calibration timing test in short mode")
	}

	t.Run("reasonable target at 1 MiB", func(t *testing.T) {
		d := measureSinglePass(1024)
		target := max(8*d, 20*stdtime.Millisecond)

		got, err := Calibrate(target, 1024)
		if err != nil {
			t.Fatalf("Calibrate(%v, 1024) unexpected error: %v", target, err)
		}
		if got < 1 || got > defaultMaxTime {
			t.Errorf("Calibrate(%v, 1024) time = %d, want in [1, %d]", target, got, defaultMaxTime)
		}
	})

	t.Run("clamped to defaultMaxTime at 256 KiB", func(t *testing.T) {
		d := measureSinglePass(256)
		target := max(64*d, 50*stdtime.Millisecond)

		got, err := Calibrate(target, 256)
		if err != nil {
			t.Fatalf("Calibrate(%v, 256) unexpected error: %v", target, err)
		}
		if got != defaultMaxTime {
			t.Errorf("Calibrate(%v, 256) time = %d, want %d", target, got, defaultMaxTime)
		}
	})
}
