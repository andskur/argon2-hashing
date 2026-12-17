package argon2

import (
	"errors"
	"testing"
	stdtime "time"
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

func TestCalibrateReasonableTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping calibration timing test in short mode")
	}

	cases := []struct {
		name     string
		target   stdtime.Duration
		memoryKB uint32
	}{
		{"100ms at 256 KiB", 100 * stdtime.Millisecond, 256},
		{"200ms at 1 MiB", 200 * stdtime.Millisecond, 1024},
		{"500ms at 4 MiB", 500 * stdtime.Millisecond, 4 * 1024},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Calibrate(tc.target, tc.memoryKB)
			if err != nil {
				t.Fatalf("Calibrate(%v, %d) unexpected error: %v", tc.target, tc.memoryKB, err)
			}
			if got < 1 || got > defaultMaxTime {
				t.Errorf("Calibrate(%v, %d) time = %d, want in [1, %d]", tc.target, tc.memoryKB, got, defaultMaxTime)
			}
		})
	}
}
