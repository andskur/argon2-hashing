# argon2-hashing

[![Go Reference](https://pkg.go.dev/badge/github.com/andskur/argon2-hashing.svg)](https://pkg.go.dev/github.com/andskur/argon2-hashing)
[![CI](https://github.com/andskur/argon2-hashing/actions/workflows/ci.yml/badge.svg)](https://github.com/andskur/argon2-hashing/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/andskur/argon2-hashing)](https://goreportcard.com/report/github.com/andskur/argon2-hashing)
[![codecov](https://codecov.io/gh/andskur/argon2-hashing/graph/badge.svg)](https://app.codecov.io/gh/andskur/argon2-hashing)

**argon2-hashing** (`package argon2`) provides Argon2id password hashing and constant-time verification on top of Go's [golang.org/x/crypto/argon2](https://pkg.go.dev/golang.org/x/crypto/argon2) package.

With this library you can:
* Hash passwords with Argon2id using a `crypto/rand` salt and standard [PHC string format](https://c2sp.org/phc-strings) (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`).
* Verify hashes in constant time with strict pre-hashing parameter, length, and cost bounds (`Limits`).
* Detect stale parameters, legacy v0.1 hashes, retired pepper IDs, or bcrypt hashes with `NeedsRehash`, and upgrade them at login.
* Calibrate the Argon2id time cost on your production hardware with `Calibrate`.
* Apply an optional HMAC-SHA256 pre-hashing pepper with zero-downtime key rotation (`Pepper`).
* Migrate existing `$2a$`, `$2b$`, and `$2y$` bcrypt users to Argon2id (`Hasher.AcceptBcrypt`).
* Hash, verify, calibrate, and inspect hashes from the terminal using the `argon2-hashing` CLI.

The package-level API matches the high-level Argon2 API accepted in [golang/go#16971](https://github.com/golang/go/issues/16971) (`NewHash`, `Check`, `Cost`, `Calibrate`, `RecommendedTime`, `RecommendedMemory`), plus `NeedsRehash` and `RecommendedThreads` so callers can adopt parameter upgrades and switch imports cleanly if upstream ships it. Only Argon2id is generated.

## Installation

Requires **Go 1.26 or later**.

```sh
go get github.com/andskur/argon2-hashing@v0.2.1
```

To install the CLI tool:

```sh
go install github.com/andskur/argon2-hashing/cmd/argon2-hashing@v0.2.1
```

## Quick Start

For most applications, use the package-level functions directly:

```go
package main

import (
	"errors"
	"fmt"
	"log"

	"github.com/andskur/argon2-hashing"
)

func main() {
	password := "correct horse battery staple"

	// Hash using RFC 9106 recommended defaults (t=3, m=64 MiB, p=4).
	hash, err := argon2.NewHash(password, argon2.RecommendedTime, argon2.RecommendedMemory)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(hash)

	// Verify in constant time.
	if err := argon2.Check(hash, password); err != nil {
		if errors.Is(err, argon2.ErrMismatchedHashAndPassword) {
			log.Fatal("invalid password")
		}
		log.Fatal(err)
	}

	// Check whether an existing hash matches the target parameters and format.
	rehash, err := argon2.NeedsRehash(hash, argon2.RecommendedTime, argon2.RecommendedMemory)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("needs rehash:", rehash)

	// Inspect the cost parameters encoded in a hash.
	t, m, p, err := argon2.Cost(hash)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("time=%d memoryKB=%d threads=%d\n", t, m, p)
}
```

* `NewHash(password, time, memoryKB)` uses `RecommendedThreads` (4), a 16-byte random salt, and a 32-byte derived key. Unpeppered hashes conform to the [C2SP phc-strings](https://c2sp.org/phc-strings) specification.
* `NewHash`, `Calibrate`, and `NeedsRehash` enforce a minimum `memoryKB` of 19 MiB (`19456` KiB, OWASP minimum) and return `ErrInvalidParams` below it to catch values passed in MiB by mistake (for example `64` instead of `65536`). Callers that need lower memory can use `Hasher` (which keeps its `8 * p` KiB floor), and `Check` and `Cost` still read stored low-memory hashes.
* `Check(hash, password)` and `Cost(hash)` read standard PHC Argon2id (`v=19`) hashes as well as v0.1 legacy hashes. At the package level, bcrypt, `argon2i`, `argon2d`, and hashes with `keyid` or `data` parameters return `ErrUnsupportedHash`.
* `Calibrate(target, memoryKB)` benchmarks Argon2id on the current machine to choose a `time` cost for a target duration (for example, `500 * time.Millisecond`). Run `Calibrate` at deploy time or service start-up on production hardware, never on the request path.

## Upgrading from v0.1

v0.2.0 switches from the custom v0.1 format (`argon2id$19$65536$3$2$salt$hash`) to standard PHC strings (`$argon2id$v=19$m=65536,t=3,p=4$...`).

* **Mixed-version rollout rule:** v0.1.x cannot parse standard PHC strings, while v0.2.0 still verifies v0.1 legacy strings and reports `NeedsRehash == true` for them. **Deploy v0.2.0 to every instance before any instance writes a new hash** (or keep all writes on one version until the rollout finishes).
* **Strict parsing and bounds:** v0.2.x enforces bounds before allocating memory or running Argon2id (`MaxMemoryKB` default 2 GiB, `MaxTime` 32, `MaxThreads` 64, `MaxHashLen` 512 bytes, salt 8-48 bytes on write and 8-64 bytes on read, key 16-64 bytes on read and 32-64 bytes on write). Every hash written by v0.2.0 or v0.1.3 with a salt up to 64 bytes still verifies, while legacy v0.1 hashes with a salt or key longer than 64 bytes fail with `ErrInvalidHash` even if `Limits` are raised, and costs above `Limits` fail with `ErrHashTooCostly`.
* **Backward-compatible wrappers:** `GenerateFromPassword`, `CompareHashAndPassword`, `Params`, `DefaultParams`, `Params.Check`, and `GenerateRandomBytes` remain as deprecated wrappers so existing callers still compile. `GenerateFromPassword` now writes standard PHC strings and validates parameters before generating a salt.

## bcrypt Migration

`Hasher` supports opt-in verification of `$2a$`, `$2b$`, and `$2y$` bcrypt hashes (with `Limits.MaxBcryptCost` defaulting to 16) so applications can migrate users transparently at login:

```go
h := &argon2.Hasher{
	AcceptBcrypt: true,
}

if err := h.Check(stored, pw); err != nil {
	return err
}
if stale, _ := h.NeedsRehash(stored); stale {
	if fresh, err := h.NewHash(pw); err == nil {
		saveHash(user, fresh)
	}
}
```

Notes on bcrypt migration:
* Standard bcrypt hashes only the first 72 bytes of a password. A longer password still verifies against an existing bcrypt hash, and the new Argon2id hash written at login covers the full password.
* `NeedsRehash` always returns `true` for valid bcrypt hashes within `Limits.MaxBcryptCost`.
* `Hasher.Cost` returns `ErrUnsupportedHash` for bcrypt hashes even when `AcceptBcrypt` is true.
* Bcrypt hashes cannot carry a pepper. When `RequirePepper` is true, `Check` rejects bcrypt hashes with `ErrPepperRequired`. Deployments migrating bcrypt users at login must keep `RequirePepper` false until bcrypt migration finishes, then enable `RequirePepper`.

## Pepper and Key Rotation

> **Key storage and key loss:** Store pepper keys in a secrets manager or HSM, never alongside your password hashes. Losing a pepper key makes every hash created under that key permanently unusable.

A `Pepper` applies an application-wide secret key via `HMAC-SHA256(Key, password)` before passing the 32-byte MAC to Argon2id. New hashes record `pepper=<id>` in the PHC parameter segment:

```text
$argon2id$v=19$m=65536,t=3,p=4,pepper=k2$<salt>$<hash>
```

Unpeppered hashes follow the [C2SP phc-strings](https://c2sp.org/phc-strings) specification. Peppered hashes add a `,pepper=<id>` parameter that the spec does not define (never mapped to C2SP's `keyid`, which identifies a key for Argon2's secret input), so other Argon2 libraries will not read peppered hashes.

To rotate keys without invalidating existing users, set the new active key in `Pepper.ID` / `Pepper.Key` and keep retired keys in `Pepper.Previous` (read-only):

```go
h := &argon2.Hasher{
	Pepper: &argon2.Pepper{
		ID:  "k2", // 1-16 chars, [a-z0-9-]
		Key: activeKeyBytes, // at least 32 bytes
		Previous: map[string][]byte{
			"k1": retiredKeyBytes,
		},
	},
	// Enable RequirePepper once all legacy unpeppered and bcrypt hashes are migrated.
	RequirePepper: false,
}
```

* `Check` looks up the `pepper=<id>` parameter in `Pepper.Key` or `Pepper.Previous`, returning `ErrUnknownPepper` if the ID is missing or `Pepper` is nil.
* `NeedsRehash` returns `true` for hashes signed with a retired ID in `Previous` or hashes missing a pepper when `Pepper != nil` or `RequirePepper` is true.
* When `RequirePepper` is true, `NewHash` returns `ErrPepperRequired` when no `Pepper` is configured, and `Check` rejects unpeppered hashes (including bcrypt hashes) with `ErrPepperRequired`.
* CLI users: `--pepper-file` reads the file byte-for-byte (including any trailing newline), so generate raw binary key files, for example:
  ```sh
  openssl rand -out pepper.key 32
  ```

## CLI

Install the CLI:

```sh
go install github.com/andskur/argon2-hashing/cmd/argon2-hashing@v0.2.1
```

Passwords are read from the terminal without echo or from piped stdin (with a single trailing `\r\n` or `\n` stripped), never from CLI arguments. Pepper keys are read from `--pepper-file`, never passed as flags.

| Command | Description | Exit codes |
| --- | --- | --- |
| `argon2-hashing hash [-t 3] [-m 65536] [--pepper-file F --pepper-id ID]` | Hash a password from terminal or stdin | `0` ok, `2` error |
| `argon2-hashing verify HASH [--accept-bcrypt] [--pepper-file F --pepper-id ID]` | Verify a password against `HASH` | `0` match, `1` mismatch, `2` error |
| `argon2-hashing calibrate [-target 500ms] [-m 65536]` | Print calibrated `time=` and measured duration | `0` ok, `2` error |
| `argon2-hashing inspect HASH [-t 3] [-m 65536] [--pepper-id ID]` | Print variant, version, cost, lengths, pepper ID, and `needs_rehash` | `0` ok, `2` error |

`inspect` accepts `--pepper-id` without requiring the key file so you can check `needs_rehash` against an active pepper ID. Remember that `hash` and `verify` read `--pepper-file` byte-for-byte (including any trailing newline).

## Choosing Parameters

[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) Section 4 defines two recommended Argon2id configurations:

1. **First recommended option:** `t=1`, `m=2 GiB` (`2*1024*1024` KiB), `p=4`, when 2 GiB per hash is affordable.
2. **Second recommended option (memory-constrained, package default):** `t=3`, `m=64 MiB` (`65536` KiB), `p=4`.

The package defaults (`RecommendedTime = 3`, `RecommendedMemory = 65536`, `RecommendedThreads = 4`) match RFC 9106's second option and exceed the minimum configurations in the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Beside `RecommendedMemory`, the package-level `NewHash`, `Calibrate`, and `NeedsRehash` functions enforce a 19 MiB (`19456` KiB, OWASP minimum) floor and return `ErrInvalidParams` below it to catch values passed in MiB by mistake (for example `64` instead of `65536`). `Hasher` keeps its `8 * p` KiB floor, and `Check` and `Cost` still read stored low-memory hashes.

Unpeppered hashes conform to the [C2SP phc-strings](https://c2sp.org/phc-strings) specification (peppered hashes add `,pepper=<id>`, which is not in the spec and is never mapped to `keyid`).

Argon2id accepts the following parameters:
* `m` (`MemoryKB`): Memory usage in kibibytes (KiB). Must be at least `19456` KiB for `NewHash`, `Calibrate`, and `NeedsRehash`, or at least `8 * p` KiB for `Hasher`.
* `t` (`Time`): Number of passes (iterations) over memory.
* `p` (`Threads`): Number of parallel lanes (threads). Changing `p` changes the derived key output, so `NewHash` keeps it fixed at `RecommendedThreads` (4).
* `SaltLen`: Random salt length in bytes (16 by default, valid range 8-48 on write to match C2SP `phc-strings`, and 8-64 on read so every hash written by v0.2.0 or v0.1.3 still verifies).
* `KeyLen`: Derived key length in bytes (32 by default, valid range 32-64 on write, and 16-64 on read, which is stricter than C2SP `phc-strings`'s 12-byte minimum).

To tune `t` for your hardware and latency budget (for example 250ms-500ms), run `Calibrate(target, memoryKB)` or `argon2-hashing calibrate` at deploy time or service start-up on production hardware, never on the request path. If a single pass at `t=1` already exceeds `target`, `Calibrate` returns `1` and `ErrCalibration` so you can lower `memoryKB`.

## Post-Quantum Note

Argon2id needs no post-quantum migration. Password hashing relies on symmetric/hash-based operations and memory-hard computation rather than the public-key primitives addressed by post-quantum transitions in [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (final, October 2026), and 256-bit derived keys (plus 256-bit HMAC-SHA256 pepper keys) retain their security margin against quadratic search.

## Thanks to

* [Alex Edwards](https://github.com/alexedwards) - For the [article](https://www.alexedwards.net/blog/how-to-hash-and-verify-passwords-with-argon2-in-go) that inspired this package.
* [Matt Silverlock](https://github.com/elithrar) - For the [simple-scrypt](https://github.com/elithrar/simple-scrypt) package that shaped the original v0.1 design.

## Authors

* **Andrey Skurlatov** - [andskur](https://github.com/andskur)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
