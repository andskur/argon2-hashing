// Command argon2-hashing provides terminal utilities to hash, verify,
// calibrate, and inspect Argon2id password hashes.
package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/andskur/argon2-hashing"
	"golang.org/x/term"
)

const (
	maxPasswordInputBytes = 1024 * 1024
	minMemoryKB           = 19 * 1024
)

func main() {
	os.Exit(run(
		os.Args[1:],
		os.Stdin,
		func() bool {
			return term.IsTerminal(int(os.Stdin.Fd()))
		},
		func() ([]byte, error) {
			return term.ReadPassword(int(os.Stdin.Fd()))
		},
		os.Stdout,
		os.Stderr,
	))
}

func run(
	args []string,
	stdin io.Reader,
	isTerminal func() bool,
	readPassword func() ([]byte, error),
	stdout, stderr io.Writer,
) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help":
		printRootUsage(stdout)
		return 0
	case "help":
		return runHelp(args[1:], stdout, stderr)
	case "hash":
		return runHash(args[1:], stdin, isTerminal, readPassword, stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdin, isTerminal, readPassword, stdout, stderr)
	case "calibrate":
		return runCalibrate(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printRootUsage(stderr)
		return 2
	}
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stdout)
		return 0
	}
	if len(args) > 1 {
		fmt.Fprintf(stderr, "help: expected at most 1 argument, got %d\n\n", len(args))
		printRootUsage(stderr)
		return 2
	}
	switch args[0] {
	case "hash":
		printHashUsage(stdout)
		return 0
	case "verify":
		printVerifyUsage(stdout)
		return 0
	case "calibrate":
		printCalibrateUsage(stdout)
		return 0
	case "inspect":
		printInspectUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printRootUsage(stderr)
		return 2
	}
}

func runHash(
	args []string,
	stdin io.Reader,
	isTerminal func() bool,
	readPassword func() ([]byte, error),
	stdout, stderr io.Writer,
) int {
	fs := flag.NewFlagSet("hash", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var timeCost uint64
	var memoryKB uint64
	var pepperFile string
	var pepperID string
	fs.Uint64Var(&timeCost, "t", uint64(argon2.RecommendedTime), "")
	fs.Uint64Var(&memoryKB, "m", uint64(argon2.RecommendedMemory), "")
	fs.StringVar(&pepperFile, "pepper-file", "", "")
	fs.StringVar(&pepperID, "pepper-id", "", "")

	pos, err := parseArgsFlexible(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printHashUsage(stdout)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "hash: %v\n\n", err)
		printHashUsage(stderr)
		return 2
	}
	if len(pos) > 0 {
		fmt.Fprintln(stderr, "hash: unexpected positional arguments (passwords must be read from terminal or stdin)")
		return 2
	}
	if err := validateCostFlags(timeCost, memoryKB); err != nil {
		fmt.Fprintf(stderr, "hash: %v\n", err)
		return 2
	}

	pepper, err := loadPepper(pepperFile, pepperID)
	if err != nil {
		fmt.Fprintf(stderr, "hash: %v\n", err)
		return 2
	}
	if pepper != nil {
		defer clear(pepper.Key)
	}

	password, err := readPasswordInput(stdin, isTerminal, readPassword, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "hash: %v\n", err)
		return 2
	}
	if password == "" {
		fmt.Fprintln(stderr, "hash: empty password")
		return 2
	}

	h := &argon2.Hasher{
		Time:     uint32(timeCost),
		MemoryKB: uint32(memoryKB),
		Threads:  argon2.RecommendedThreads,
		Pepper:   pepper,
	}
	encoded, err := h.NewHash(password)
	if err != nil {
		fmt.Fprintf(stderr, "hash: %v\n", err)
		return 2
	}

	fmt.Fprintln(stdout, encoded)
	return 0
}

func runVerify(
	args []string,
	stdin io.Reader,
	isTerminal func() bool,
	readPassword func() ([]byte, error),
	stdout, stderr io.Writer,
) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var acceptBcrypt bool
	var pepperFile string
	var pepperID string
	fs.BoolVar(&acceptBcrypt, "accept-bcrypt", false, "")
	fs.StringVar(&pepperFile, "pepper-file", "", "")
	fs.StringVar(&pepperID, "pepper-id", "", "")

	pos, err := parseArgsFlexible(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printVerifyUsage(stdout)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n\n", err)
		printVerifyUsage(stderr)
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprintf(stderr, "verify: expected 1 positional argument (HASH), got %d\n\n", len(pos))
		printVerifyUsage(stderr)
		return 2
	}
	hashArg := pos[0]

	pepper, err := loadPepper(pepperFile, pepperID)
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return 2
	}
	if pepper != nil {
		defer clear(pepper.Key)
	}

	password, err := readPasswordInput(stdin, isTerminal, readPassword, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return 2
	}

	h := &argon2.Hasher{
		AcceptBcrypt: acceptBcrypt,
		Pepper:       pepper,
	}
	err = h.Check(hashArg, password)
	if err == nil {
		return 0
	}
	if errors.Is(err, argon2.ErrMismatchedHashAndPassword) {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "verify: %v\n", err)
	return 2
}

func runCalibrate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("calibrate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var target time.Duration
	var memoryKB uint64
	fs.DurationVar(&target, "target", 500*time.Millisecond, "")
	fs.Uint64Var(&memoryKB, "m", uint64(argon2.RecommendedMemory), "")

	pos, err := parseArgsFlexible(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printCalibrateUsage(stdout)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "calibrate: %v\n\n", err)
		printCalibrateUsage(stderr)
		return 2
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "calibrate: expected 0 positional arguments, got %d\n\n", len(pos))
		printCalibrateUsage(stderr)
		return 2
	}
	if target <= 0 {
		fmt.Fprintln(stderr, "calibrate: target duration must be greater than 0")
		return 2
	}
	if err := validateMemoryFlag(memoryKB); err != nil {
		fmt.Fprintf(stderr, "calibrate: %v\n", err)
		return 2
	}

	start := time.Now()
	timeCost, err := argon2.Calibrate(target, uint32(memoryKB))
	dur := time.Since(start)
	if err != nil {
		fmt.Fprintf(stderr, "calibrate: %v\n", err)
		return 2
	}

	fmt.Fprintf(stdout, "time=%d duration=%s\n", timeCost, dur)
	return 0
}

func runInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var targetTime uint64
	var targetMemory uint64
	var pepperID string
	fs.Uint64Var(&targetTime, "t", uint64(argon2.RecommendedTime), "")
	fs.Uint64Var(&targetMemory, "m", uint64(argon2.RecommendedMemory), "")
	fs.StringVar(&pepperID, "pepper-id", "", "")

	pos, err := parseArgsFlexible(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		printInspectUsage(stdout)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n\n", err)
		printInspectUsage(stderr)
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprintf(stderr, "inspect: expected 1 positional argument (HASH), got %d\n\n", len(pos))
		printInspectUsage(stderr)
		return 2
	}
	if err := validateCostFlags(targetTime, targetMemory); err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return 2
	}
	hashArg := pos[0]

	t, m, p, err := argon2.Cost(hashArg)
	if err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return 2
	}
	var rehash bool
	if pepperID != "" {
		// Placeholder 32-byte key used solely for NeedsRehash ID comparison; never hashes.
		h := &argon2.Hasher{
			Time:     uint32(targetTime),
			MemoryKB: uint32(targetMemory),
			Threads:  argon2.RecommendedThreads,
			Pepper:   &argon2.Pepper{ID: pepperID, Key: make([]byte, 32)},
		}
		rehash, err = h.NeedsRehash(hashArg)
	} else {
		rehash, err = argon2.NeedsRehash(hashArg, uint32(targetTime), uint32(targetMemory))
	}
	if err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return 2
	}

	info, err := extractInspectInfo(hashArg)
	if err != nil {
		fmt.Fprintf(stderr, "inspect: %v\n", err)
		return 2
	}

	fmt.Fprintf(stdout, "variant: %s\n", info.variant)
	fmt.Fprintf(stdout, "version: %s\n", info.version)
	fmt.Fprintf(stdout, "m: %d\n", m)
	fmt.Fprintf(stdout, "t: %d\n", t)
	fmt.Fprintf(stdout, "p: %d\n", p)
	fmt.Fprintf(stdout, "salt_length: %d\n", info.saltLen)
	fmt.Fprintf(stdout, "key_length: %d\n", info.keyLen)
	fmt.Fprintf(stdout, "pepper_id: %s\n", info.pepperID)
	fmt.Fprintf(stdout, "needs_rehash: %t\n", rehash)
	return 0
}

type inspectInfo struct {
	variant  string
	version  string
	saltLen  int
	keyLen   int
	pepperID string
}

func extractInspectInfo(encoded string) (inspectInfo, error) {
	if strings.HasPrefix(encoded, "$argon2id$") {
		parts := strings.Split(encoded, "$")
		if len(parts) != 6 {
			return inspectInfo{}, argon2.ErrInvalidHash
		}
		version, ok := strings.CutPrefix(parts[2], "v=")
		if !ok {
			return inspectInfo{}, argon2.ErrInvalidHash
		}
		pepperID := "none"
		for _, param := range strings.Split(parts[3], ",") {
			if id, ok := strings.CutPrefix(param, "pepper="); ok {
				pepperID = id
				break
			}
		}
		salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
		if err != nil {
			return inspectInfo{}, argon2.ErrInvalidHash
		}
		key, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
		if err != nil {
			return inspectInfo{}, argon2.ErrInvalidHash
		}
		return inspectInfo{
			variant:  "argon2id",
			version:  version,
			saltLen:  len(salt),
			keyLen:   len(key),
			pepperID: pepperID,
		}, nil
	}

	parts := strings.Split(encoded, "$")
	if len(parts) != 7 || parts[0] != "argon2id" {
		return inspectInfo{}, argon2.ErrInvalidHash
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil {
		return inspectInfo{}, argon2.ErrInvalidHash
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(parts[6])
	if err != nil {
		return inspectInfo{}, argon2.ErrInvalidHash
	}
	return inspectInfo{
		variant:  "argon2id (legacy v0.1)",
		version:  parts[1],
		saltLen:  len(salt),
		keyLen:   len(key),
		pepperID: "none",
	}, nil
}

// parseArgsFlexible parses flags anywhere in args (before or after positional
// arguments), stopping flag parsing only after an explicit "--" separator.
func parseArgsFlexible(fs *flag.FlagSet, args []string) ([]string, error) {
	type boolFlagger interface {
		IsBoolFlag() bool
	}

	var positional []string
	remaining := args
	for len(remaining) > 0 {
		arg := remaining[0]
		if arg == "--" {
			positional = append(positional, remaining[1:]...)
			break
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			remaining = remaining[1:]
			continue
		}

		consume := 0
		if eq := strings.IndexByte(arg, '='); eq >= 0 {
			if fs.Lookup(flagName(arg[:eq])) != nil {
				consume = 1
			}
		} else if f := fs.Lookup(flagName(arg)); f != nil {
			if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
				consume = 1
			} else if len(remaining) >= 2 {
				consume = 2
			}
		}

		if consume == 0 {
			// Let FlagSet report unknown flags, bad syntax, missing values, or flag.ErrHelp.
			if err := fs.Parse(remaining); err != nil {
				return nil, err
			}
			break
		}
		if err := fs.Parse(remaining[:consume]); err != nil {
			return nil, err
		}
		remaining = remaining[consume:]
	}
	return positional, nil
}

func flagName(arg string) string {
	return strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
}

func validateCostFlags(timeCost, memoryKB uint64) error {
	if timeCost < 1 {
		return fmt.Errorf("time cost -t must be at least 1")
	}
	if timeCost > math.MaxUint32 {
		return fmt.Errorf("time cost -t exceeds uint32 range")
	}
	return validateMemoryFlag(memoryKB)
}

func validateMemoryFlag(memoryKB uint64) error {
	if memoryKB < minMemoryKB {
		return fmt.Errorf("memory cost -m must be at least %d KiB (19 MiB)", minMemoryKB)
	}
	if memoryKB > math.MaxUint32 {
		return fmt.Errorf("memory cost -m exceeds uint32 range")
	}
	return nil
}

func loadPepper(pepperFile, pepperID string) (*argon2.Pepper, error) {
	if pepperFile == "" && pepperID == "" {
		return nil, nil
	}
	if pepperFile == "" || pepperID == "" {
		return nil, errors.New("both --pepper-file and --pepper-id must be provided together")
	}
	key, err := os.ReadFile(pepperFile)
	if err != nil {
		return nil, fmt.Errorf("read pepper file: %w", err)
	}
	return &argon2.Pepper{
		ID:  pepperID,
		Key: key,
	}, nil
}

func readPasswordInput(
	stdin io.Reader,
	isTerminal func() bool,
	readPassword func() ([]byte, error),
	stderr io.Writer,
) (string, error) {
	if isTerminal() {
		fmt.Fprint(stderr, "Password: ")
		pwBytes, err := readPassword()
		fmt.Fprintln(stderr)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		pw := string(pwBytes)
		clear(pwBytes)
		return pw, nil
	}

	raw, err := io.ReadAll(io.LimitReader(stdin, maxPasswordInputBytes+1))
	if err != nil {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	if len(raw) > maxPasswordInputBytes {
		clear(raw)
		return "", fmt.Errorf("password input exceeds %d bytes", maxPasswordInputBytes)
	}
	pw := string(raw)
	clear(raw)
	if strings.HasSuffix(pw, "\r\n") {
		pw = pw[:len(pw)-2]
	} else {
		pw = strings.TrimSuffix(pw, "\n")
	}
	return pw, nil
}

func printRootUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  argon2-hashing <command> [arguments]

Commands:
  hash       hash a password from terminal or stdin
  verify     verify a password against a hash
  calibrate  find a time cost for a target duration
  inspect    inspect parameters and rehash status of a hash

Run "argon2-hashing <command> -h" for command flags.
`)
}

func printHashUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  argon2-hashing hash [-t 3] [-m 65536] [--pepper-file F --pepper-id ID]

Flags:
  -t uint            Argon2id time cost (iterations, >= 1) (default 3)
  -m uint            Argon2id memory cost in KiB (>= 19456, 19 MiB) (default 65536)
  -pepper-file file  path to raw pepper key file (>= 32 bytes; read byte-for-byte, trailing newline included)
  -pepper-id id      pepper key identifier (1-16 chars, [a-z0-9-])
`)
}

func printVerifyUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  argon2-hashing verify HASH [--accept-bcrypt] [--pepper-file F --pepper-id ID]

Flags:
  -accept-bcrypt     accept bcrypt ($2a$, $2b$, $2y$) hashes
  -pepper-file file  path to raw pepper key file (>= 32 bytes; read byte-for-byte, trailing newline included)
  -pepper-id id      pepper key identifier (1-16 chars, [a-z0-9-])
`)
}

func printCalibrateUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  argon2-hashing calibrate [-target 500ms] [-m 65536]

Flags:
  -target duration   target hashing duration (> 0) (default 500ms)
  -m uint            Argon2id memory cost in KiB (>= 19456, 19 MiB) (default 65536)
`)
}

func printInspectUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  argon2-hashing inspect HASH [-t 3] [-m 65536] [--pepper-id ID]

Flags:
  -t uint            target Argon2id time cost (>= 1) (default 3)
  -m uint            target Argon2id memory cost in KiB (>= 19456, 19 MiB) (default 65536)
  -pepper-id id      active pepper ID for needs_rehash check (1-16 chars, [a-z0-9-])

Without -pepper-id, any peppered hash reports needs_rehash: true.
`)
}
