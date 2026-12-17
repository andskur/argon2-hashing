# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| v0.2.x | Yes |
| v0.1.x | No (upgrade to v0.2.0) |

## Reporting a Vulnerability

Please report security vulnerabilities privately through GitHub Security Advisories:

https://github.com/andskur/argon2-hashing/security/advisories/new

Do not open public GitHub issues, pull requests, or discussions for suspected security vulnerabilities.

When submitting a report, please include:
* A description of the issue and its potential impact.
* Steps to reproduce or a minimal proof of concept.
* Affected versions or configuration (for example, `Hasher` options, pepper settings, or CLI usage).

## Security Design Notes

* **Strict parsing and resource bounds:** `Check`, `Cost`, `NeedsRehash`, and `NewHash` validate string length, version, parameter syntax, base64 encoding, salt/key lengths, and `Limits` (`MaxHashLen`, `MaxMemoryKB`, `MaxTime`, `MaxThreads`, `MaxBcryptCost`) before allocating memory or executing Argon2id or bcrypt.
* **Constant-time verification:** Derived keys are compared using `crypto/subtle.ConstantTimeCompare`.
* **Operational practices:** Store `Pepper` keys in a secrets manager or HSM separate from stored password hashes, and run `Calibrate` at deploy time or start-up on production hardware rather than on the request path.
