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

// Calibrate measures Argon2id execution time on the current hardware and
// returns a time cost parameter (in iterations) suitable for achieving the
// target duration t at memoryKB KiB of memory and RecommendedThreads (4).
//
// Calibrate is intended to be run at deploy time or service start-up on
// production hardware, never on the request path. Total execution time stays
// under roughly four times t plus one warm-up pass at time cost 1.
//
// If t is not positive or memoryKB is below 8*RecommendedThreads (32 KiB),
// Calibrate returns 0 and ErrInvalidParams. If memoryKB exceeds
// 2 GiB (2*1024*1024 KiB), it returns 0 and ErrHashTooCostly. If a single
// pass at time cost 1 already exceeds t, Calibrate returns 1 and
// ErrCalibration.
func Calibrate(t stdtime.Duration, memoryKB uint32) (time uint32, err error) {
	if t <= 0 || uint64(memoryKB) < 8*uint64(RecommendedThreads) {
		return 0, ErrInvalidParams
	}
	if memoryKB > defaultMaxMemoryKB {
		return 0, ErrHashTooCostly
	}

	// Step 1: One warm-up run at t=1.
	_ = xargon2.IDKey(calibrationPassword, calibrationSalt, 1, memoryKB, RecommendedThreads, defaultKeyLen)

	// Step 2: Time three runs at t=1 and take the median.
	var samples [3]stdtime.Duration
	for i := range samples {
		start := stdtime.Now()
		_ = xargon2.IDKey(calibrationPassword, calibrationSalt, 1, memoryKB, RecommendedThreads, defaultKeyLen)
		samples[i] = stdtime.Since(start)
	}
	slices.Sort(samples[:])
	d1 := samples[1]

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

	for est > 1 {
		start := stdtime.Now()
		_ = xargon2.IDKey(calibrationPassword, calibrationSalt, est, memoryKB, RecommendedThreads, defaultKeyLen)
		elapsed := stdtime.Since(start)
		if elapsed <= t {
			break
		}
		var next uint32
		if elapsed > 0 {
			next = uint32(int64(est) * int64(t) / int64(elapsed))
		}
		if next >= est {
			next = est - 1
		}
		if next < 1 {
			next = 1
		}
		est = next
	}

	// Step 5: Return the calibrated time cost.
	return est, nil
}
