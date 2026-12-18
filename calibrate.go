package argon2

import (
	"slices"
	stdtime "time"

	xargon2 "golang.org/x/crypto/argon2"
)

var (
	calibrationPassword = []byte("calibration-password")
	calibrationSalt     = make([]byte, defaultSaltLen)
)

const (
	calibrationBatchTarget = 10 * stdtime.Millisecond
	calibrationMaxBatch    = 1024
)

// Calibrate measures Argon2id execution time on the current hardware and
// returns a time cost parameter (in iterations) suitable for achieving the
// target duration t at memoryKB KiB of memory and RecommendedThreads (4).
//
// Calibrate is intended to be run at deploy time or service start-up on
// production hardware, never on the request path. Total execution time stays
// under roughly four times t plus one warm-up pass at time cost 1.
//
// If t is not positive or memoryKB is below 19 MiB (19456 KiB, OWASP minimum),
// Calibrate returns 0 and ErrInvalidParams. This floor catches values passed in
// MiB by mistake (such as 64 instead of 65536); callers that need lower memory
// can benchmark with [Hasher] directly. If memoryKB exceeds 2 GiB
// (2*1024*1024 KiB), it returns 0 and ErrHashTooCostly. If a single pass at
// time cost 1 already exceeds t, Calibrate returns 1 and ErrCalibration.
func Calibrate(t stdtime.Duration, memoryKB uint32) (time uint32, err error) {
	return calibrateWith(t, memoryKB, func(timeCost uint32) stdtime.Duration {
		start := stdtime.Now()
		_ = xargon2.IDKey(calibrationPassword, calibrationSalt, timeCost, memoryKB, RecommendedThreads, defaultKeyLen)
		return stdtime.Since(start)
	})
}

func calibrateWith(t stdtime.Duration, memoryKB uint32, runPass func(timeCost uint32) stdtime.Duration) (uint32, error) {
	if t <= 0 || memoryKB < minMemoryKB {
		return 0, ErrInvalidParams
	}
	if memoryKB > defaultMaxMemoryKB {
		return 0, ErrHashTooCostly
	}

	// Step 1: One warm-up run at t=1.
	_ = runPass(1)

	// Step 2: Time three runs at t=1 and take the median.
	var samples [3]stdtime.Duration
	for i := range samples {
		samples[i] = runPass(1)
	}
	slices.Sort(samples[:])
	d1 := samples[1]

	// If single-pass runs measure as non-positive under a coarse timer tick,
	// accumulate runs at t=1 until cumulative duration reaches 10ms.
	if d1 <= 0 {
		var batchElapsed stdtime.Duration
		var batchCount int
		for batchCount < calibrationMaxBatch && batchElapsed < calibrationBatchTarget {
			batchElapsed += runPass(1)
			batchCount++
		}
		if batchElapsed > 0 {
			d1 = max(batchElapsed/stdtime.Duration(batchCount), 1)
		} else {
			d1 = 0
		}
	}

	// Step 3: Target shorter than one pass.
	if d1 > t {
		return 1, ErrCalibration
	}

	// Step 4: Estimate t, clamp to [1, defaultMaxTime], and step down while
	// a timed run exceeds the target duration.
	est := defaultMaxTime
	if d1 > 0 {
		est64 := int64(t / d1)
		if est64 < 1 {
			est64 = 1
		} else if est64 > int64(defaultMaxTime) {
			est64 = int64(defaultMaxTime)
		}
		est = uint32(est64)
	}

	if est > 1 {
		for {
			elapsed := runPass(est)
			if elapsed <= t {
				break
			}
			if est == 1 {
				return 1, ErrCalibration
			}
			next := uint32(float64(est) * float64(t) / float64(elapsed))
			if next >= est {
				next = est - 1
			}
			if next < 1 {
				next = 1
			}
			est = next
		}
	}

	// Step 5: Return the calibrated time cost.
	return est, nil
}
