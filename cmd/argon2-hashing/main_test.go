package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andskur/argon2-hashing"
	"golang.org/x/crypto/bcrypt"
)

var updateGolden = flag.Bool("update", false, "update golden files in testdata")

const (
	testPHCCurrent = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testPHCLowCost = "$argon2id$v=19$m=32,t=1,p=4$c29tZXNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testPHCMinCost = "$argon2id$v=19$m=19456,t=1,p=4$c29tZXNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testPHCPepper  = "$argon2id$v=19$m=65536,t=3,p=4,pepper=prod-1$c29tZXNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testLegacyHash = "argon2id$19$65536$3$2$6pAg+fVI2vB9uenAuOTK0A$VPg50e+vxRnvQ8dIFSg1HFNYHYcxEW+Dx47O6vipImU"
)

func assertGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatalf("MkdirAll(testdata): %v", err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatalf("WriteFile(%s): %v", path, err)
		}
		return
	}
	wantBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", path, err)
	}
	want := string(wantBytes)
	if got != want {
		t.Errorf("golden mismatch for %s:\ngot:\n%q\nwant:\n%q", name, got, want)
	}
}

func runCLI(args []string, stdin string) (code int, stdout, stderr string) {
	var outBuf, errBuf bytes.Buffer
	code = run(
		args,
		strings.NewReader(stdin),
		func() bool { return false },
		func() ([]byte, error) { return nil, errors.New("unexpected terminal read") },
		&outBuf,
		&errBuf,
	)
	return code, outBuf.String(), errBuf.String()
}

func writePepperKeyFile(t *testing.T, key []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pepper.key")
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatalf("WriteFile(pepper): %v", err)
	}
	return path
}

func normalizePHCOutput(t *testing.T, out string) string {
	t.Helper()
	trimmed := strings.TrimSuffix(out, "\n")
	parts := strings.Split(trimmed, "$")
	if len(parts) != 6 {
		t.Fatalf("expected 6 PHC segments in %q, got %d", out, len(parts))
	}
	if _, err := base64.RawStdEncoding.Strict().DecodeString(parts[4]); err != nil {
		t.Fatalf("invalid base64 salt in %q: %v", out, err)
	}
	if _, err := base64.RawStdEncoding.Strict().DecodeString(parts[5]); err != nil {
		t.Fatalf("invalid base64 key in %q: %v", out, err)
	}
	parts[4] = "<SALT>"
	parts[5] = "<KEY>"
	return strings.Join(parts, "$") + "\n"
}

func TestGoldenRootAndHelp(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "no args",
			args:       nil,
			wantCode:   2,
			wantStderr: "root_no_args.stderr",
		},
		{
			name:       "help flag",
			args:       []string{"--help"},
			wantCode:   0,
			wantStdout: "root_help.stdout",
		},
		{
			name:       "short help flag",
			args:       []string{"-h"},
			wantCode:   0,
			wantStdout: "root_help.stdout",
		},
		{
			name:       "help subcommand",
			args:       []string{"help"},
			wantCode:   0,
			wantStdout: "root_help.stdout",
		},
		{
			name:       "unknown command",
			args:       []string{"bogus"},
			wantCode:   2,
			wantStderr: "root_unknown.stderr",
		},
		{
			name:       "help unknown command",
			args:       []string{"help", "bogus"},
			wantCode:   2,
			wantStderr: "root_unknown.stderr",
		},
		{
			name:       "hash help",
			args:       []string{"hash", "--help"},
			wantCode:   0,
			wantStdout: "hash_help.stdout",
		},
		{
			name:       "help hash",
			args:       []string{"help", "hash"},
			wantCode:   0,
			wantStdout: "hash_help.stdout",
		},
		{
			name:       "verify help",
			args:       []string{"verify", "-h"},
			wantCode:   0,
			wantStdout: "verify_help.stdout",
		},
		{
			name:       "calibrate help",
			args:       []string{"calibrate", "-h"},
			wantCode:   0,
			wantStdout: "calibrate_help.stdout",
		},
		{
			name:       "inspect help",
			args:       []string{"inspect", "-h"},
			wantCode:   0,
			wantStdout: "inspect_help.stdout",
		},
		{
			name:       "inspect help after hash",
			args:       []string{"inspect", testPHCCurrent, "--help"},
			wantCode:   0,
			wantStdout: "inspect_help.stdout",
		},
		{
			name:       "verify help after hash",
			args:       []string{"verify", testPHCCurrent, "--help"},
			wantCode:   0,
			wantStdout: "verify_help.stdout",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tc.args, "")
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, stdout, stderr)
			}
			if tc.wantStdout != "" {
				assertGolden(t, tc.wantStdout, stdout)
			} else if stdout != "" {
				t.Errorf("unexpected stdout: %q", stdout)
			}
			if tc.wantStderr != "" {
				assertGolden(t, tc.wantStderr, stderr)
			} else if stderr != "" {
				t.Errorf("unexpected stderr: %q", stderr)
			}
		})
	}

	t.Run("low memory target flag rejected", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"inspect", testPHCCurrent, "-t", "1", "-m", "64"}, "")
		if code != 2 || stdout != "" {
			t.Fatalf("code=%d stdout=%q, want code 2 and empty stdout", code, stdout)
		}
		want := "inspect: memory cost -m must be at least 19456 KiB (19 MiB)\n"
		if stderr != want {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	})
}

func TestGoldenHash(t *testing.T) {
	t.Run("piped stdin success", func(t *testing.T) {
		const pw = "correct horse battery staple"
		code, stdout, stderr := runCLI([]string{"hash", "-t", "1", "-m", "19456"}, pw+"\n")
		if code != 0 || stderr != "" {
			t.Fatalf("hash failed: code=%d stderr=%q", code, stderr)
		}
		assertGolden(t, "hash_ok.stdout", normalizePHCOutput(t, stdout))
		hash := strings.TrimSuffix(stdout, "\n")
		if err := argon2.Check(hash, pw); err != nil {
			t.Errorf("argon2.Check failed: %v", err)
		}
	})

	t.Run("piped stdin CRLF and interior spaces", func(t *testing.T) {
		const pw = "  leading and  interior spaces  "
		code, stdout, stderr := runCLI([]string{"hash", "-t", "1", "-m", "19456"}, pw+"\r\n")
		if code != 0 || stderr != "" {
			t.Fatalf("hash failed: code=%d stderr=%q", code, stderr)
		}
		hash := strings.TrimSuffix(stdout, "\n")
		if err := argon2.Check(hash, pw); err != nil {
			t.Errorf("argon2.Check failed: %v", err)
		}
	})

	t.Run("piped stdin strips only single trailing newline", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"hash", "-t", "1", "-m", "19456"}, "pw\n\n")
		if code != 0 || stderr != "" {
			t.Fatalf("hash failed: code=%d stderr=%q", code, stderr)
		}
		hash := strings.TrimSuffix(stdout, "\n")
		if err := argon2.Check(hash, "pw\n"); err != nil {
			t.Errorf("argon2.Check(\"pw\\n\") failed: %v", err)
		}
		if err := argon2.Check(hash, "pw"); !errors.Is(err, argon2.ErrMismatchedHashAndPassword) {
			t.Errorf("argon2.Check(\"pw\") = %v, want ErrMismatchedHashAndPassword", err)
		}
	})

	t.Run("empty password rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			stdin string
		}{
			{"empty stdin", ""},
			{"lone LF", "\n"},
			{"lone CRLF", "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, stdout, stderr := runCLI([]string{"hash", "-t", "1", "-m", "19456"}, tc.stdin)
				if code != 2 || stdout != "" {
					t.Fatalf("code=%d stdout=%q, want code 2 and empty stdout", code, stdout)
				}
				assertGolden(t, "hash_empty_password.stderr", stderr)
			})
		}
	})

	t.Run("pepper file success", func(t *testing.T) {
		key := bytes.Repeat([]byte{0x42}, 32)
		pepperPath := writePepperKeyFile(t, key)
		const pw = "peppered-secret"

		code, stdout, stderr := runCLI(
			[]string{"hash", "-t", "1", "-m", "19456", "--pepper-file", pepperPath, "--pepper-id", "k1"},
			pw+"\n",
		)
		if code != 0 || stderr != "" {
			t.Fatalf("hash with pepper failed: code=%d stderr=%q", code, stderr)
		}
		assertGolden(t, "hash_pepper_ok.stdout", normalizePHCOutput(t, stdout))

		hash := strings.TrimSuffix(stdout, "\n")
		h := &argon2.Hasher{Pepper: &argon2.Pepper{ID: "k1", Key: key}}
		if err := h.Check(hash, pw); err != nil {
			t.Errorf("peppered Check failed: %v", err)
		}
		if strings.Contains(stdout, string(key)) || strings.Contains(stderr, string(key)) {
			t.Error("pepper key leaked to output")
		}
	})

	t.Run("terminal prompt success", func(t *testing.T) {
		var outBuf, errBuf bytes.Buffer
		const pw = "terminal-secret"
		code := run(
			[]string{"hash", "-t", "1", "-m", "19456"},
			strings.NewReader(""),
			func() bool { return true },
			func() ([]byte, error) { return []byte(pw), nil },
			&outBuf,
			&errBuf,
		)
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, errBuf.String())
		}
		assertGolden(t, "hash_terminal.stderr", errBuf.String())
		hash := strings.TrimSuffix(outBuf.String(), "\n")
		if err := argon2.Check(hash, pw); err != nil {
			t.Errorf("argon2.Check failed: %v", err)
		}
		if strings.Contains(outBuf.String(), pw) || strings.Contains(errBuf.String(), pw) {
			t.Error("password leaked to output")
		}
	})

	t.Run("terminal read error", func(t *testing.T) {
		var outBuf, errBuf bytes.Buffer
		code := run(
			[]string{"hash", "-t", "1", "-m", "19456"},
			strings.NewReader(""),
			func() bool { return true },
			func() ([]byte, error) { return nil, errors.New("tty error") },
			&outBuf,
			&errBuf,
		)
		if code != 2 || outBuf.Len() != 0 {
			t.Fatalf("code=%d stdout=%q, want code 2 and empty stdout", code, outBuf.String())
		}
		assertGolden(t, "hash_terminal_err.stderr", errBuf.String())
	})

	errCases := []struct {
		name       string
		args       []string
		goldenName string
		secret     string
	}{
		{
			name:       "positional password rejected",
			args:       []string{"hash", "-t", "1", "-m", "19456", "my-secret-password"},
			goldenName: "hash_positional_arg.stderr",
			secret:     "my-secret-password",
		},
		{
			name:       "zero time rejected",
			args:       []string{"hash", "-t", "0", "-m", "19456"},
			goldenName: "hash_zero_time.stderr",
		},
		{
			name:       "low memory rejected",
			args:       []string{"hash", "-t", "1", "-m", "64"},
			goldenName: "hash_low_mem.stderr",
		},
		{
			name:       "pepper id without file rejected",
			args:       []string{"hash", "--pepper-id", "k1"},
			goldenName: "hash_pepper_mismatch_flags.stderr",
		},
		{
			name:       "pepper file without id rejected",
			args:       []string{"hash", "--pepper-file", "nonexistent.key"},
			goldenName: "hash_pepper_mismatch_flags.stderr",
		},
		{
			name:       "bad flag rejected",
			args:       []string{"hash", "--unknown"},
			goldenName: "hash_bad_flag.stderr",
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tc.args, "unused\n")
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("unexpected stdout: %q", stdout)
			}
			assertGolden(t, tc.goldenName, stderr)
			if tc.secret != "" && (strings.Contains(stdout, tc.secret) || strings.Contains(stderr, tc.secret)) {
				t.Errorf("secret %q leaked in output", tc.secret)
			}
		})
	}

	t.Run("short pepper key rejected by Hasher.NewHash", func(t *testing.T) {
		shortKey := []byte("too-short-secret-key")
		pepperPath := writePepperKeyFile(t, shortKey)
		code, stdout, stderr := runCLI(
			[]string{"hash", "-t", "1", "-m", "19456", "--pepper-file", pepperPath, "--pepper-id", "k1"},
			"pw\n",
		)
		if code != 2 || stdout != "" {
			t.Fatalf("code=%d stdout=%q, want code 2 and empty stdout", code, stdout)
		}
		assertGolden(t, "hash_short_pepper.stderr", stderr)
		if strings.Contains(stderr, string(shortKey)) {
			t.Error("pepper key bytes leaked to stderr")
		}
	})

	t.Run("missing pepper file and uint32 overflow and stdin limits", func(t *testing.T) {
		code, stdout, stderr := runCLI(
			[]string{"hash", "-t", "1", "-m", "19456", "--pepper-file", filepath.Join(t.TempDir(), "missing.key"), "--pepper-id", "k1"},
			"pw\n",
		)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "read pepper file:") {
			t.Fatalf("missing pepper file: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		code, stdout, stderr = runCLI([]string{"hash", "-t", "4294967296", "-m", "19456"}, "pw\n")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "uint32 range") {
			t.Fatalf("time overflow: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		code, stdout, stderr = runCLI([]string{"hash", "-t", "1", "-m", "4294967296"}, "pw\n")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "uint32 range") {
			t.Fatalf("memory overflow: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		code, stdout, stderr = runCLI([]string{"hash", "-t", "33", "-m", "19456"}, "pw\n")
		if code != 2 || stdout != "" || !strings.Contains(stderr, argon2.ErrHashTooCostly.Error()) {
			t.Fatalf("costly time: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		oversize := strings.Repeat("a", maxPasswordInputBytes+1)
		code, stdout, stderr = runCLI([]string{"hash", "-t", "1", "-m", "19456"}, oversize)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "exceeds") {
			t.Fatalf("oversize stdin: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
}

func TestGoldenVerify(t *testing.T) {
	const pw = "verify-secret"
	hash, err := (&argon2.Hasher{Time: 1, MemoryKB: 32, Threads: argon2.RecommendedThreads}).NewHash(pw)
	if err != nil {
		t.Fatalf("Hasher.NewHash: %v", err)
	}

	bcryptRaw, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt.GenerateFromPassword: %v", err)
	}
	bcryptHash := string(bcryptRaw)

	pepperKey := bytes.Repeat([]byte{0x7a}, 32)
	pepperPath := writePepperKeyFile(t, pepperKey)
	pepperedHash, err := (&argon2.Hasher{
		Time:     1,
		MemoryKB: 32,
		Pepper:   &argon2.Pepper{ID: "prod-1", Key: pepperKey},
	}).NewHash(pw)
	if err != nil {
		t.Fatalf("peppered NewHash: %v", err)
	}

	t.Run("match exit 0", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"verify", hash}, pw+"\n")
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("code=%d stdout=%q stderr=%q, want 0 and empty output", code, stdout, stderr)
		}
	})

	t.Run("mismatch exit 1", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"verify", hash}, "wrong-password\n")
		if code != 1 || stdout != "" {
			t.Fatalf("code=%d stdout=%q, want 1 and empty stdout", code, stdout)
		}
		assertGolden(t, "verify_mismatch.stderr", stderr)
		if strings.Contains(stderr, "wrong-password") {
			t.Error("password leaked to stderr")
		}
	})

	t.Run("invalid hash exit 2", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"verify", "not-a-hash"}, pw+"\n")
		if code != 2 || stdout != "" {
			t.Fatalf("code=%d stdout=%q, want 2 and empty stdout", code, stdout)
		}
		assertGolden(t, "verify_invalid_hash.stderr", stderr)
	})

	t.Run("bcrypt rejected without flag exit 2", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"verify", bcryptHash}, pw+"\n")
		if code != 2 || stdout != "" {
			t.Fatalf("code=%d stdout=%q, want 2 and empty stdout", code, stdout)
		}
		assertGolden(t, "verify_bcrypt_rejected.stderr", stderr)
	})

	t.Run("bcrypt flags before and after HASH", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"flag before", []string{"verify", "--accept-bcrypt", bcryptHash}},
			{"flag after", []string{"verify", bcryptHash, "--accept-bcrypt"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, stdout, stderr := runCLI(tc.args, pw+"\r\n")
				if code != 0 || stdout != "" || stderr != "" {
					t.Fatalf("match: code=%d stdout=%q stderr=%q", code, stdout, stderr)
				}
				code, stdout, stderr = runCLI(tc.args, "wrong\n")
				if code != 1 || stdout != "" {
					t.Fatalf("mismatch: code=%d stdout=%q", code, stdout)
				}
				assertGolden(t, "verify_mismatch.stderr", stderr)
			})
		}
	})

	t.Run("pepper flags before and after HASH", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"flags before", []string{"verify", "--pepper-file", pepperPath, "--pepper-id", "prod-1", pepperedHash}},
			{"flags after", []string{"verify", pepperedHash, "--pepper-file", pepperPath, "--pepper-id", "prod-1"}},
			{"flags split", []string{"verify", "--pepper-file", pepperPath, pepperedHash, "--pepper-id", "prod-1"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, stdout, stderr := runCLI(tc.args, pw+"\n")
				if code != 0 || stdout != "" || stderr != "" {
					t.Fatalf("match: code=%d stdout=%q stderr=%q", code, stdout, stderr)
				}
			})
		}

		// Unknown pepper ID exits 2.
		code, _, stderr := runCLI(
			[]string{"verify", pepperedHash, "--pepper-file", pepperPath, "--pepper-id", "other-1"},
			pw+"\n",
		)
		if code != 2 {
			t.Fatalf("unknown pepper code=%d, want 2", code)
		}
		assertGolden(t, "verify_unknown_pepper.stderr", stderr)

		// Missing pepper flags for peppered hash exits 2.
		code, _, stderr = runCLI([]string{"verify", pepperedHash}, pw+"\n")
		if code != 2 {
			t.Fatalf("missing pepper code=%d, want 2", code)
		}
		assertGolden(t, "verify_unknown_pepper.stderr", stderr)
	})

	t.Run("terminal prompt verify", func(t *testing.T) {
		var outBuf, errBuf bytes.Buffer
		code := run(
			[]string{"verify", hash},
			strings.NewReader(""),
			func() bool { return true },
			func() ([]byte, error) { return []byte(pw), nil },
			&outBuf,
			&errBuf,
		)
		if code != 0 || outBuf.Len() != 0 {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		assertGolden(t, "hash_terminal.stderr", errBuf.String())
	})

	t.Run("double dash positional terminator", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"verify", "--", "-invalid-hash"}, pw+"\n")
		if code != 2 || stdout != "" {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		assertGolden(t, "verify_invalid_hash.stderr", stderr)
	})

	t.Run("empty password still accepted by verify", func(t *testing.T) {
		emptyHash, err := (&argon2.Hasher{Time: 1, MemoryKB: 32, Threads: argon2.RecommendedThreads}).NewHash("")
		if err != nil {
			t.Fatalf("Hasher.NewHash(\"\"): %v", err)
		}
		code, stdout, stderr := runCLI([]string{"verify", emptyHash}, "\n")
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("match: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		code, stdout, stderr = runCLI([]string{"verify", emptyHash}, "nonempty\n")
		if code != 1 || stdout != "" {
			t.Fatalf("mismatch: code=%d stdout=%q", code, stdout)
		}
		assertGolden(t, "verify_mismatch.stderr", stderr)
	})

	t.Run("missing hash and extra positional arg exit 2", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"verify"}, pw+"\n")
		if code != 2 || stdout != "" {
			t.Fatalf("missing hash: code=%d stdout=%q", code, stdout)
		}
		assertGolden(t, "verify_missing_hash.stderr", stderr)

		code, stdout, stderr = runCLI([]string{"verify", hash, "accidental-pw"}, pw+"\n")
		if code != 2 || stdout != "" {
			t.Fatalf("extra arg: code=%d stdout=%q", code, stdout)
		}
		assertGolden(t, "verify_extra_arg.stderr", stderr)
		if strings.Contains(stderr, "accidental-pw") {
			t.Error("extra positional password leaked to stderr")
		}
	})
}

func TestGoldenCalibrate(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"calibrate", "-target", "500ms", "-m", "19456"}, "")
		if code != 0 || stderr != "" {
			t.Fatalf("calibrate failed: code=%d stderr=%q", code, stderr)
		}
		re := regexp.MustCompile(`^time=(\d+) duration=(\S+)\n$`)
		m := re.FindStringSubmatch(stdout)
		if m == nil {
			t.Fatalf("unexpected calibrate output format: %q", stdout)
		}
		parsedTime, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil || parsedTime < 1 {
			t.Errorf("invalid calibrated time %q: %v", m[1], err)
		}
		parsedDur, err := time.ParseDuration(m[2])
		if err != nil || parsedDur <= 0 {
			t.Errorf("invalid calibrated duration %q: %v", m[2], err)
		}
		normalized := "time=<TIME> duration=<DURATION>\n"
		assertGolden(t, "calibrate_ok.stdout", normalized)
	})

	t.Run("target too short exit 2", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"calibrate", "-target", "1ns", "-m", "65536"}, "")
		if code != 2 || stdout != "" {
			t.Fatalf("code=%d stdout=%q, want 2 and empty stdout", code, stdout)
		}
		assertGolden(t, "calibrate_too_short.stderr", stderr)
	})

	t.Run("invalid target and flags exit 2", func(t *testing.T) {
		code, _, stderr := runCLI([]string{"calibrate", "-target", "0s"}, "")
		if code != 2 {
			t.Fatalf("code=%d, want 2", code)
		}
		assertGolden(t, "calibrate_bad_target.stderr", stderr)

		code, _, stderr = runCLI([]string{"calibrate", "-m", "64"}, "")
		if code != 2 {
			t.Fatalf("code=%d, want 2", code)
		}
		assertGolden(t, "calibrate_low_mem.stderr", stderr)

		code, _, stderr = runCLI([]string{"calibrate", "extra"}, "")
		if code != 2 {
			t.Fatalf("code=%d, want 2", code)
		}
		assertGolden(t, "calibrate_extra_arg.stderr", stderr)
	})
}

func TestGoldenInspect(t *testing.T) {
	bcryptRaw, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt.GenerateFromPassword: %v", err)
	}

	cases := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "PHC current defaults flags after",
			args:       []string{"inspect", testPHCCurrent, "-t", "3", "-m", "65536"},
			wantCode:   0,
			wantStdout: "inspect_phc_ok.stdout",
		},
		{
			name:       "PHC current defaults flags before",
			args:       []string{"inspect", "-t", "3", "-m", "65536", testPHCCurrent},
			wantCode:   0,
			wantStdout: "inspect_phc_ok.stdout",
		},
		{
			name:       "PHC needs rehash",
			args:       []string{"inspect", testPHCLowCost, "-t", "3", "-m", "65536"},
			wantCode:   0,
			wantStdout: "inspect_phc_rehash.stdout",
		},
		{
			name:       "PHC matches custom cost",
			args:       []string{"inspect", "-t", "1", "-m", "19456", testPHCMinCost},
			wantCode:   0,
			wantStdout: "inspect_phc_low_ok.stdout",
		},
		{
			name:       "PHC peppered without pepper-id",
			args:       []string{"inspect", testPHCPepper},
			wantCode:   0,
			wantStdout: "inspect_phc_pepper.stdout",
		},
		{
			name:       "PHC peppered matching pepper-id after hash",
			args:       []string{"inspect", testPHCPepper, "--pepper-id", "prod-1"},
			wantCode:   0,
			wantStdout: "inspect_phc_pepper_match.stdout",
		},
		{
			name:       "PHC peppered matching pepper-id before hash",
			args:       []string{"inspect", "--pepper-id", "prod-1", testPHCPepper},
			wantCode:   0,
			wantStdout: "inspect_phc_pepper_match.stdout",
		},
		{
			name:       "PHC peppered mismatched pepper-id",
			args:       []string{"inspect", testPHCPepper, "--pepper-id", "prod-2"},
			wantCode:   0,
			wantStdout: "inspect_phc_pepper.stdout",
		},
		{
			name:       "PHC invalid pepper-id",
			args:       []string{"inspect", testPHCPepper, "--pepper-id", "BAD"},
			wantCode:   2,
			wantStderr: "inspect_bad_pepper_id.stderr",
		},
		{
			name:       "legacy v0.1",
			args:       []string{"inspect", testLegacyHash},
			wantCode:   0,
			wantStdout: "inspect_legacy.stdout",
		},
		{
			name:       "bcrypt unsupported",
			args:       []string{"inspect", string(bcryptRaw)},
			wantCode:   2,
			wantStderr: "inspect_unsupported.stderr",
		},
		{
			name:       "malformed hash",
			args:       []string{"inspect", "not-a-hash"},
			wantCode:   2,
			wantStderr: "inspect_invalid.stderr",
		},
		{
			name:       "missing hash",
			args:       []string{"inspect"},
			wantCode:   2,
			wantStderr: "inspect_missing_hash.stderr",
		},
		{
			name:       "bad target time",
			args:       []string{"inspect", testPHCCurrent, "-t", "0"},
			wantCode:   2,
			wantStderr: "inspect_bad_time.stderr",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tc.args, "")
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, stdout, stderr)
			}
			if tc.wantStdout != "" {
				assertGolden(t, tc.wantStdout, stdout)
			} else if stdout != "" {
				t.Errorf("unexpected stdout: %q", stdout)
			}
			if tc.wantStderr != "" {
				assertGolden(t, tc.wantStderr, stderr)
			} else if stderr != "" {
				t.Errorf("unexpected stderr: %q", stderr)
			}
		})
	}

	t.Run("low memory target flag rejected", func(t *testing.T) {
		code, stdout, stderr := runCLI([]string{"inspect", testPHCCurrent, "-t", "1", "-m", "64"}, "")
		if code != 2 || stdout != "" {
			t.Fatalf("code=%d stdout=%q, want code 2 and empty stdout", code, stdout)
		}
		want := "inspect: memory cost -m must be at least 19456 KiB (19 MiB)\n"
		if stderr != want {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	})
}

func TestCLIBinaryEndToEnd(t *testing.T) {
	binName := "argon2-hashing"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)

	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	const pw = "e2e-binary-password"

	// 1. hash
	hashCmd := exec.Command(binPath, "hash", "-t", "1", "-m", "19456")
	hashCmd.Stdin = strings.NewReader(pw + "\n")
	hashOut, err := hashCmd.Output()
	if err != nil {
		t.Fatalf("binary hash failed: %v", err)
	}
	hash := strings.TrimSpace(string(hashOut))
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=1,p=4$") {
		t.Fatalf("unexpected hash output: %q", hash)
	}

	// 2. inspect
	inspectCmd := exec.Command(binPath, "inspect", hash, "-t", "1", "-m", "19456")
	inspectOut, err := inspectCmd.Output()
	if err != nil {
		t.Fatalf("binary inspect failed: %v", err)
	}
	assertGolden(t, "inspect_phc_low_ok.stdout", string(inspectOut))

	// 3. verify match (exit 0)
	verifyOK := exec.Command(binPath, "verify", hash)
	verifyOK.Stdin = strings.NewReader(pw + "\n")
	if err := verifyOK.Run(); err != nil {
		t.Fatalf("binary verify match failed: %v", err)
	}

	// 4. verify mismatch (exit 1)
	verifyMismatch := exec.Command(binPath, "verify", hash)
	verifyMismatch.Stdin = strings.NewReader("wrong\n")
	err = verifyMismatch.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("binary verify mismatch err = %v, want exit code 1", err)
	}

	// 5. verify invalid hash (exit 2)
	verifyInvalid := exec.Command(binPath, "verify", "invalid")
	verifyInvalid.Stdin = strings.NewReader(pw + "\n")
	err = verifyInvalid.Run()
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("binary verify invalid err = %v, want exit code 2", err)
	}

	// 6. calibrate (exit 0)
	calCmd := exec.Command(binPath, "calibrate", "-target", "500ms", "-m", "19456")
	calOut, err := calCmd.Output()
	if err != nil {
		t.Fatalf("binary calibrate failed: %v", err)
	}
	if !strings.HasPrefix(string(calOut), "time=") || !strings.Contains(string(calOut), " duration=") {
		t.Fatalf("unexpected binary calibrate output: %q", string(calOut))
	}
}
