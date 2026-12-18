# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-12-18

### Changed

* **Salt cap on write:** Salts are capped at 48 bytes on write (`Hasher.NewHash`, package-level `NewHash`, and deprecated `GenerateFromPassword`), returning `ErrInvalidParams` above 48 bytes to match the C2SP `phc-strings` spec.
* **Package-level memory floor:** `NewHash`, `Calibrate`, `NeedsRehash` (and the CLI `-m` flag) enforce a minimum of 19 MiB (`19456` KiB, OWASP minimum), returning `ErrInvalidParams` below it to catch memory values given in MiB by mistake. `Hasher` and the deprecated `v0.1` functions keep their existing lower floors.

### Unchanged

* Every hash written by `v0.1.3` or `v0.2.0` still verifies: `Check` and `Cost` continue accepting salts up to 64 bytes and stored low-memory hashes.

### Added

* Go doc examples `ExampleNewHash`, `ExampleCheck`, and `ExampleNeedsRehash` in `example_test.go`.
* C2SP `phc-strings` conformance test suite in `c2sp_test.go` and 48/49-byte salt fuzz seeds in `fuzz_test.go`.

### Docs

* Updated format link to `https://c2sp.org/phc-strings`, documented the `,pepper=<id>` extension in `README.md` and `SECURITY.md`, noted the 16-byte minimum read output (stricter than C2SP's 12 bytes), and documented the package-level 19 MiB memory floor beside `RecommendedMemory`.

## [0.2.0] - 2026-12-17

### Upgrade and Rollout Notes

* **Mixed-version fleets:** `v0.2.0` writes standard PHC strings (`$argon2id$v=19$m=65536,t=3,p=4$...`) that `v0.1.x` cannot parse, while `v0.2.0` still verifies `v0.1` legacy strings (`argon2id$19$...`) and reports `NeedsRehash == true` for them. Deploy `v0.2.0` to every instance before any instance writes a new hash, or keep writes on one version until the rollout finishes.
* **Stricter bounds on legacy hashes:** `v0.1.3`'s `Params.Check` enforced no upper bounds, so it could write hashes with salt or key lengths over 64 bytes, `t` over 32, `p` over 64, or `m` over 2 GiB. In `v0.2.0`, hashes with salt or key lengths above 64 bytes fail with `ErrInvalidHash` (even with raised `Limits`), and parameters exceeding `Limits` fail with `ErrHashTooCostly`. Hashes written with `v0.1.3`'s `DefaultParams` (16-byte salt, 32-byte key, t=3, 64 MiB, 2 threads) are within the new limits.

### Added

* Package-level API matching the Go API accepted in `golang/go#16971` (plus `NeedsRehash` and `RecommendedThreads`): `NewHash`, `Check`, `Cost`, `Calibrate`, `NeedsRehash`, `RecommendedTime` (`3`), `RecommendedMemory` (`64 * 1024`), and `RecommendedThreads` (`4`).
* `Hasher` type for advanced configuration, along with `Limits` (`MaxMemoryKB` default 2 GiB, `MaxTime` 32, `MaxThreads` 64, `MaxBcryptCost` 16, `MaxHashLen` 512) and `DefaultLimits`.
* Standard PHC string encoding (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`) and strict pre-hashing parser bounds.
* Optional HMAC-SHA256 pre-hashing `Pepper` support (`ID`, `Key`, `Previous` retired keys map, `pepper=<id>` PHC parameter, and `RequirePepper` enforcement).
* Opt-in bcrypt migration (`Hasher.AcceptBcrypt`) verifying `$2a$`, `$2b$`, and `$2y$` hashes (truncating passwords to 72 bytes to match standard bcrypt) and always reporting `NeedsRehash == true` for valid bcrypt hashes.
* New sentinel errors: `ErrUnsupportedHash`, `ErrHashTooCostly`, `ErrUnknownPepper`, `ErrPepperRequired`, and `ErrCalibration`.
* Terminal CLI `cmd/argon2-hashing` with `hash`, `verify`, `calibrate`, and `inspect` subcommands, reading passwords from terminal without echo (`golang.org/x/term`) or piped stdin.
* GitHub Actions CI (`.github/workflows/ci.yml`) running `gofmt`, `go vet`, `staticcheck`, `govulncheck`, `go test -race -cover`, and fuzz tests across Go 1.26.x and 1.27.x on Linux, macOS, and Windows, plus `.github/dependabot.yml`.
* Reference vector tests (reference implementation `test.c`), cross-library interop fixtures (`argon2-cffi`, `libsodium`, PHP), `v0.1.3` legacy hash fixtures, malformed input tests, fuzz tests (`FuzzCheck`, `FuzzRoundTrip`), and benchmarks.

### Changed

* Raised minimum Go version in `go.mod` to `1.26.0`, updated `golang.org/x/crypto` to `v0.62.0`, and added `golang.org/x/term` (`v0.49.0`) for CLI password input.
* New package-level API defaults: t=3, 64 MiB, 4 threads (`RecommendedTime`, `RecommendedMemory`, `RecommendedThreads`), RFC 9106's second option. The deprecated `DefaultParams` is unchanged (t=3, 64 MiB, 2 threads).
* Updated `GenerateFromPassword` to write standard PHC strings and validate parameters before generating a salt; updated `CompareHashAndPassword` to delegate to `Check`.
* Replaced Travis CI (`.travis.yml`, `go.test.sh`, `coverage.txt`) with GitHub Actions CI.

### Deprecated

* Retained `GenerateFromPassword`, `CompareHashAndPassword`, `Params`, `DefaultParams`, `Params.Check`, and `GenerateRandomBytes` as deprecated wrappers so existing `v0.1` callers continue to compile.

### Fixed

* Fixed `v0.1.3` parser panics on malformed stored hashes (iterations `0`, parallelism `0`, parallelism `256` wrapping to `0` in `uint8`, and an empty hash segment) and unbounded memory allocation during parsing. Recorded as a robustness fix, with no security advisory and no CVE.
* Fixed parameter validation order so parameters are validated before generating a random salt, enforced strict `argon2id` prefix checks, and corrected an error comment that referenced scrypt.

## [0.1.3] - 2020-04-05

* Previous stable release using the `v0.1` custom hash format (`argon2id$19$m$t$p$salt$hash`).

[Unreleased]: https://github.com/andskur/argon2-hashing/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/andskur/argon2-hashing/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/andskur/argon2-hashing/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/andskur/argon2-hashing/releases/tag/v0.1.3
