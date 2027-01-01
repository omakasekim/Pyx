package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/omakasekim/Pyx/pkg/gatekeeper"
)

func TestCLIVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--version"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), Version) {
		t.Fatalf("expected version %s in stdout, got %q", Version, stdout.String())
	}
}

func TestCLIInspectInlineJSONAndText(t *testing.T) {
	// Strict mode on hazardous query -> exit 1 with valid JSON report
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--inspect", "ALTER TABLE users ADD COLUMN phone VARCHAR(20);",
		"--mode", "strict",
		"--format", "json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 on hazardous query in strict mode, got %d (stderr=%q)", code, stderr.String())
	}
	var report gatekeeper.InspectReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("failed to parse JSON report: %v (raw=%q)", err, stdout.String())
	}
	if report.Clean || !report.Blocked || report.HazardCount != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}

	// Audit mode on same hazardous query -> exit 0
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--inspect", "ALTER TABLE users ADD COLUMN phone VARCHAR(20);",
		"--mode", "audit",
		"--format", "text",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0 in audit mode, got %d", code)
	}
	if !strings.Contains(stdout.String(), "TABLE_LOCK_DDL") {
		t.Fatalf("expected TABLE_LOCK_DDL in text output, got %q", stdout.String())
	}

	// Clean query -> exit 0
	stdout.Reset()
	code = run([]string{
		"--inspect", "SET LOCAL lock_timeout = '2s'; ALTER TABLE users ADD COLUMN phone VARCHAR(20);",
		"--mode", "strict",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0 on clean query, got %d (out=%q)", code, stdout.String())
	}
}

func TestCLIInspectFileAndStdinWithPolicy(t *testing.T) {
	dir := t.TempDir()
	sqlFile := filepath.Join(dir, "migration.sql")
	sqlContent := "-- Safe migration\nSET LOCAL lock_timeout = '10s';\nALTER TABLE users ADD COLUMN bio TEXT;\n"
	if err := os.WriteFile(sqlFile, []byte(sqlContent), 0o600); err != nil {
		t.Fatalf("write sql file: %v", err)
	}

	// Exceeds --max-lock-timeout 5s -> exit 1
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--inspect-file", sqlFile,
		"--max-lock-timeout", "5s",
		"--format", "json",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 when lock_timeout exceeds max-lock-timeout, got %d", code)
	}
	var report gatekeeper.InspectReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal file report: %v", err)
	}
	if report.Source != sqlFile || report.HazardCount == 0 {
		t.Fatalf("unexpected file report: %+v", report)
	}

	// Stdin inspection with policy file allowlisting table
	policyFile := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyFile, []byte(`{"strict_mode":true,"allowlisted_tables":["scratch_events"]}`), 0o600); err != nil {
		t.Fatalf("write policy file: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{
		"--inspect-file", "-",
		"--policy", policyFile,
		"--format", "json",
	}, strings.NewReader("DELETE FROM scratch_events;"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0 for allowlisted table via stdin, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}
}

func TestCLIInvalidFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--mode", "invalid"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 on invalid mode, got %d", code)
	}
	stderr.Reset()
	if code := run([]string{"--format", "xml"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 on invalid format, got %d", code)
	}
	stderr.Reset()
	if code := run([]string{"--max-lock-timeout", "0s"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 on zero max-lock-timeout, got %d", code)
	}
}

func TestCLICopyPolicyFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--inspect", "COPY t FROM PROGRAM 'id'"}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("COPY PROGRAM default: exit %d, want 1 (%s)", code, stdout.String())
	}
	stdout.Reset()
	if code := run([]string{"--inspect", "COPY t FROM PROGRAM 'id'", "--copy-program", "allow"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("--copy-program allow: exit %d (%s)", code, stdout.String())
	}
	stdout.Reset()
	if code := run([]string{"--inspect", "COPY t TO '/tmp/x'", "--copy-server-file", "deny"}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("--copy-server-file deny: exit %d (%s)", code, stdout.String())
	}
	if code := run([]string{"--inspect", "SELECT 1", "--copy-program", "sometimes"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("invalid --copy-program: exit %d, want 2", code)
	}
}

func TestParseSize(t *testing.T) {
	good := map[string]int{"1024": 1024, "64KiB": 64 << 10, "256MB": 256 << 20, "1GiB": 1 << 30, "1g": 1 << 30, "512k": 512 << 10}
	for in, want := range good {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "-1", "abc", "1TB", "2g", "3GiB"} {
		if _, err := parseSize(in); err == nil {
			t.Errorf("parseSize(%q) accepted", in)
		}
	}
}

func TestCLIAllowFunctionCallFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--inspect", "SELECT 1", "--allow-function-call", "app.my_func, other_func"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("valid --allow-function-call: exit %d (%s)", code, stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"--inspect", "SELECT 1", "--allow-function-call", "a.b.c"}, strings.NewReader(""), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "allow_function_calls") {
		t.Fatalf("invalid --allow-function-call: exit %d (%s), want 2", code, stderr.String())
	}
}

func TestHelpAndExtraArguments(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--help"}, nil, &out, &errOut); code != 0 {
		t.Errorf("--help: exit %d", code)
	}
	if code := run([]string{"--inspect", "SELECT 1", "DROP TABLE t"}, nil, &out, &errOut); code != 2 {
		t.Errorf("extra argument: exit %d, want 2", code)
	}
}

func TestReportFileIsReplacedWhole(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.json")
	for _, want := range []string{"first, longer", "second"} {
		if err := writeFileAtomic(path, []byte(want)); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); string(got) != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if err := writeFileAtomic(filepath.Join(dir, "missing", "r.json"), nil); err == nil {
		t.Error("write into a missing folder succeeded")
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// --version said 0.7.0 in the 0.8.0 release.
func TestVersionMatchesChangelog(t *testing.T) {
	data, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## \[(\d[^\]]*)\]`).FindSubmatch(data)
	if m == nil || string(m[1]) != Version {
		t.Fatalf("Version is %s, the newest CHANGELOG release is %q", Version, m)
	}
}

// An empty --inspect (an unset shell variable) started the proxy and hung.
func TestEmptyInspectDoesNotStartProxy(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--inspect", "", "--listen", "256.0.0.1:1"}, strings.NewReader(""), &out, &errOut); code != 0 || !strings.Contains(out.String(), "Clean") {
		t.Errorf("--inspect \"\": exit %d, %q %q", code, out.String(), errOut.String())
	}
	if code := run([]string{"--inspect-file", "", "--listen", "256.0.0.1:1"}, strings.NewReader(""), &out, &errOut); code != 2 {
		t.Errorf("--inspect-file \"\": exit %d, want 2", code)
	}
}
