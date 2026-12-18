package argon2

import (
	"errors"
	"slices"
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
		{"memory in MiB by mistake (64)", 100 * stdtime.Millisecond, 64, ErrInvalidParams},
		{"memory one below minMemoryKB", 100 * stdtime.Millisecond, minMemoryKB - 1, ErrInvalidParams},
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

	cases := []struct {
		name     string
		memoryKB uint32
	}{
		{"RecommendedMemory", RecommendedMemory},
		{"32 MiB", 32 * 1024},
		{"19 MiB (minMemoryKB)", minMemoryKB},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Calibrate(1*stdtime.Nanosecond, tc.memoryKB)
			if got != 1 {
				t.Errorf("Calibrate(1ns, %d) time = %d, want 1", tc.memoryKB, got)
			}
			if !errors.Is(err, ErrCalibration) {
				t.Errorf("Calibrate(1ns, %d) err = %v, want ErrCalibration", tc.memoryKB, err)
			}
		})
	}
}

func TestCalibrateWithCoarseTimerBatchFallback(t *testing.T) {
	calls := 0
	got, err := calibrateWith(1*stdtime.Millisecond, RecommendedMemory, func(timeCost uint32) stdtime.Duration {
		if timeCost != 1 {
			t.Fatalf("unexpected timeCost = %d, want 1", timeCost)
		}
		calls++
		if calls <= 4 {
			return 0
		}
		if (calls-4)%5 == 0 {
			return 15 * stdtime.Millisecond
		}
		return 0
	})
	if got != 1 {
		t.Errorf("calibrateWith time = %d, want 1", got)
	}
	if !errors.Is(err, ErrCalibration) {
		t.Errorf("calibrateWith err = %v, want ErrCalibration", err)
	}
	if calls != 9 {
		t.Errorf("calls = %d, want 9 (1 warmup + 3 median + 5 batch)", calls)
	}
}

func TestCalibrateWithStepDownToTooSlowOne(t *testing.T) {
	var seen []uint32
	calls := 0
	got, err := calibrateWith(10*stdtime.Millisecond, RecommendedMemory, func(timeCost uint32) stdtime.Duration {
		calls++
		if calls <= 4 {
			return 2 * stdtime.Millisecond
		}
		seen = append(seen, timeCost)
		return stdtime.Duration(timeCost) * 15 * stdtime.Millisecond
	})
	if got != 1 {
		t.Errorf("calibrateWith time = %d, want 1", got)
	}
	if !errors.Is(err, ErrCalibration) {
		t.Errorf("calibrateWith err = %v, want ErrCalibration", err)
	}
	if len(seen) == 0 || seen[len(seen)-1] != 1 {
		t.Errorf("step-down sequence = %v, want final attempt at timeCost 1", seen)
	}
}

func TestCalibrateWithStepDownConverges(t *testing.T) {
	var seen []uint32
	calls := 0
	got, err := calibrateWith(50*stdtime.Millisecond, RecommendedMemory, func(timeCost uint32) stdtime.Duration {
		calls++
		if calls <= 4 {
			return 5 * stdtime.Millisecond
		}
		seen = append(seen, timeCost)
		return stdtime.Duration(timeCost) * 8 * stdtime.Millisecond
	})
	if err != nil {
		t.Fatalf("calibrateWith unexpected err = %v", err)
	}
	if got != 6 {
		t.Errorf("calibrateWith time = %d, want 6", got)
	}
	if !slices.Equal(seen, []uint32{10, 6}) {
		t.Errorf("step-down sequence = %v, want [10 6]", seen)
	}
}

func TestCalibrateWithZeroClockTerminates(t *testing.T) {
	calls := 0
	got, err := calibrateWith(10*stdtime.Millisecond, RecommendedMemory, func(uint32) stdtime.Duration {
		calls++
		return 0
	})
	if err != nil {
		t.Fatalf("calibrateWith unexpected err = %v", err)
	}
	if got != defaultMaxTime {
		t.Errorf("calibrateWith time = %d, want %d", got, defaultMaxTime)
	}
	wantCalls := 1 + 3 + calibrationMaxBatch + 1
	if calls != wantCalls {
		t.Errorf("calls = %d, want %d", calls, wantCalls)
	}
}

func TestCalibrateWithReasonableTarget(t *testing.T) {
	var seen []uint32
	got, err := calibrateWith(25*stdtime.Millisecond, RecommendedMemory, func(timeCost uint32) stdtime.Duration {
		seen = append(seen, timeCost)
		return stdtime.Duration(timeCost) * 5 * stdtime.Millisecond
	})
	if err != nil {
		t.Fatalf("calibrateWith unexpected err = %v", err)
	}
	if got != 5 {
		t.Errorf("calibrateWith time = %d, want 5", got)
	}
	wantSeen := []uint32{1, 1, 1, 1, 5}
	if !slices.Equal(seen, wantSeen) {
		t.Errorf("pass sequence = %v, want %v", seen, wantSeen)
	}
}

func TestCalibrateWithClampToMaxTime(t *testing.T) {
	var seen []uint32
	got, err := calibrateWith(100*stdtime.Millisecond, RecommendedMemory, func(timeCost uint32) stdtime.Duration {
		seen = append(seen, timeCost)
		return stdtime.Duration(timeCost) * stdtime.Millisecond
	})
	if err != nil {
		t.Fatalf("calibrateWith unexpected err = %v", err)
	}
	if got != defaultMaxTime {
		t.Errorf("calibrateWith time = %d, want %d", got, defaultMaxTime)
	}
	wantSeen := []uint32{1, 1, 1, 1, defaultMaxTime}
	if !slices.Equal(seen, wantSeen) {
		t.Errorf("pass sequence = %v, want %v", seen, wantSeen)
	}
}

func TestCalibrateWithDirectEstOne(t *testing.T) {
	var seen []uint32
	got, err := calibrateWith(10*stdtime.Millisecond, RecommendedMemory, func(timeCost uint32) stdtime.Duration {
		seen = append(seen, timeCost)
		return stdtime.Duration(timeCost) * 6 * stdtime.Millisecond
	})
	if err != nil {
		t.Fatalf("calibrateWith unexpected err = %v", err)
	}
	if got != 1 {
		t.Errorf("calibrateWith time = %d, want 1", got)
	}
	wantSeen := []uint32{1, 1, 1, 1}
	if !slices.Equal(seen, wantSeen) {
		t.Errorf("pass sequence = %v, want %v", seen, wantSeen)
	}
}

func TestCalibrateWithMedianFiltersWarmupAndOutlier(t *testing.T) {
	var seen []uint32
	sampleDurations := []stdtime.Duration{
		50 * stdtime.Millisecond, // warmup
		30 * stdtime.Millisecond, // slow outlier sample
		5 * stdtime.Millisecond,  // fast sample
		6 * stdtime.Millisecond,  // median sample
	}
	got, err := calibrateWith(24*stdtime.Millisecond, RecommendedMemory, func(timeCost uint32) stdtime.Duration {
		idx := len(seen)
		seen = append(seen, timeCost)
		if idx < len(sampleDurations) {
			return sampleDurations[idx]
		}
		return stdtime.Duration(timeCost) * 6 * stdtime.Millisecond
	})
	if err != nil {
		t.Fatalf("calibrateWith unexpected err = %v", err)
	}
	if got != 4 {
		t.Errorf("calibrateWith time = %d, want 4", got)
	}
	wantSeen := []uint32{1, 1, 1, 1, 4}
	if !slices.Equal(seen, wantSeen) {
		t.Errorf("pass sequence = %v, want %v", seen, wantSeen)
	}
}

func TestCalibrateWithSinglePassTooSlow(t *testing.T) {
	var seen []uint32
	got, err := calibrateWith(5*stdtime.Millisecond, RecommendedMemory, func(timeCost uint32) stdtime.Duration {
		seen = append(seen, timeCost)
		return stdtime.Duration(timeCost) * 10 * stdtime.Millisecond
	})
	if got != 1 {
		t.Errorf("calibrateWith time = %d, want 1", got)
	}
	if !errors.Is(err, ErrCalibration) {
		t.Errorf("calibrateWith err = %v, want ErrCalibration", err)
	}
	wantSeen := []uint32{1, 1, 1, 1}
	if !slices.Equal(seen, wantSeen) {
		t.Errorf("pass sequence = %v, want %v", seen, wantSeen)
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
	if raceEnabled {
		t.Skip("skipping wall-clock timing assertions under -race")
	}

	t.Run("reasonable target at minMemoryKB", func(t *testing.T) {
		d := measureSinglePass(minMemoryKB)
		target := max(4*d, 50*stdtime.Millisecond)

		got, err := Calibrate(target, minMemoryKB)
		if err != nil {
			t.Fatalf("Calibrate(%v, %d) unexpected error: %v", target, minMemoryKB, err)
		}
		if got < 1 || got > defaultMaxTime {
			t.Errorf("Calibrate(%v, %d) time = %d, want in [1, %d]", target, minMemoryKB, got, defaultMaxTime)
		}
	})

	t.Run("clamped to defaultMaxTime at minMemoryKB", func(t *testing.T) {
		d := measureSinglePass(minMemoryKB)
		target := max(64*d, 500*stdtime.Millisecond)

		got, err := Calibrate(target, minMemoryKB)
		if err != nil {
			t.Fatalf("Calibrate(%v, %d) unexpected error: %v", target, minMemoryKB, err)
		}
		if got != defaultMaxTime {
			t.Errorf("Calibrate(%v, %d) time = %d, want %d", target, minMemoryKB, got, defaultMaxTime)
		}
	})
}
