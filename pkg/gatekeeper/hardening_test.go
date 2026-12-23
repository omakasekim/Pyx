package gatekeeper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hazardTypes(hz []Hazard) string {
	var out []string
	for _, h := range hz {
		out = append(out, string(h.Type))
	}
	return strings.Join(out, " ")
}

// Each of these ran on the server while Pyx saw nothing, or crashed Pyx.
func TestStatementsThatSlippedThrough(t *testing.T) {
	const bounded = "SET lock_timeout = '2s'; "
	gk := New(true)
	for _, c := range []struct{ name, sql, want string }{
		{"unclosed REINDEX options", "REINDEX (", "TABLE_LOCK_DDL"},
		{"carriage return ends a comment", "-- note\rDROP TABLE t", "TABLE_LOCK_DDL"},
		{"timeout that rounds to 0 ms", "SET lock_timeout = '100us'; DROP TABLE t", "LOCK_TIMEOUT_DISABLED"},
		{"DISCARD ALL resets the timeout", bounded + "DISCARD ALL; DROP TABLE t", "TABLE_LOCK_DDL"},
		{"RESET of a quoted name", bounded + `RESET "lock_timeout"; DROP TABLE t`, "TABLE_LOCK_DDL"},
		{"hex escape for 0", bounded + `SET lock_timeout = E'\x30'; DROP TABLE t`, "LOCK_TIMEOUT_DISABLED"},
		{"octal escape for 0", bounded + `SET lock_timeout = E'\60'; DROP TABLE t`, "LOCK_TIMEOUT_DISABLED"},
		{"unreadable value", bounded + "SET lock_timeout = U&'0'; DROP TABLE t", "LOCK_TIMEOUT_DISABLED"},
		{"quoted set_config", bounded + `SELECT "set_config"('lock_timeout', '0', false); DROP TABLE t`, "LOCK_TIMEOUT_DISABLED"},
		{"cast in set_config", bounded + `SELECT set_config('lock_timeout'::text, '0'::text, false); DROP TABLE t`, "LOCK_TIMEOUT_DISABLED"},
		{"set_config parameter", bounded + `SELECT set_config('lock_timeout', $1, false); DROP TABLE t`, "LOCK_TIMEOUT_DISABLED"},
		{"second set_config", bounded + `SELECT set_config('lock_timeout', '1s', false), set_config('lock_timeout', '0', false); DROP TABLE t`, "LOCK_TIMEOUT_DISABLED"},
		{"set_config in a CTE", bounded + `WITH a AS (SELECT set_config('lock_timeout', '0', false)) SELECT * FROM a; DROP TABLE t`, "LOCK_TIMEOUT_DISABLED"},
		{"escape string continued on the next line", "SELECT E'a'\n'\\''; DROP TABLE t; --'", "TABLE_LOCK_DDL"},
		{"serial column", bounded + "ALTER TABLE t ADD COLUMN IF NOT EXISTS id bigserial", "TABLE_REWRITE_DDL"},
		{"identity column", bounded + "ALTER TABLE t ADD id int GENERATED ALWAYS AS IDENTITY", "TABLE_REWRITE_DDL"},
		{"stored generated column", bounded + "ALTER TABLE t ADD c int GENERATED ALWAYS AS (a + 1) STORED", "TABLE_REWRITE_DDL"},
		{"virtual generated column", bounded + "ALTER TABLE t ADD c int GENERATED ALWAYS AS (a + 1) VIRTUAL", ""},
		{"comment inside code still a comment", "-- DROP TABLE t\nSELECT 1", ""},
	} {
		if got := hazardTypes(gk.Inspect(c.sql)); got != c.want {
			t.Errorf("%s: %q: got [%s], want [%s]", c.name, c.sql, got, c.want)
		}
	}
	allow := NewWithPolicy(Policy{StrictMode: true, AllowlistedTables: []string{"scratch"}})
	if got := hazardTypes(allow.Inspect("TRUNCATE scratch *, users")); got != "TABLE_LOCK_DDL" {
		t.Errorf("TRUNCATE scratch *, users: got [%s]", got)
	}
}

func TestDoBlocks(t *testing.T) {
	gk := New(true)
	for _, c := range []struct{ sql, want string }{
		{"DO $$ BEGIN DROP TABLE t; END $$", "TABLE_LOCK_DDL"},
		{"DO LANGUAGE plpgsql $x$ BEGIN DROP TABLE t; END $x$", "TABLE_LOCK_DDL"},
		{"DO $x$ import os $x$ LANGUAGE plpython3u", ""},
		{"DO $$ BEGIN SET LOCAL lock_timeout = '2s'; DROP TABLE t; END $$", ""},
		{"DO $$ BEGIN DROP TABLE t; SET LOCAL lock_timeout = '2s'; END $$", "TABLE_LOCK_DDL"},
		{"SET lock_timeout = '2s'; DO $$ BEGIN DROP TABLE t; END $$", ""},
		{"SET lock_timeout = '2s'; DO $$ BEGIN PERFORM set_config('lock_timeout', '0', false); END $$; DROP TABLE t", "LOCK_TIMEOUT_DISABLED"},
		{"DO $$ DECLARE r record; BEGIN IF NOT EXISTS (SELECT 1 FROM x) THEN CREATE INDEX i ON t (c); ELSE DELETE FROM t; END IF; END $$", "NON_CONCURRENT_INDEX UNQUALIFIED_BULK_MUTATION"},
		{"DO $$ <<l>> BEGIN FOR r IN SELECT 1 LOOP UPDATE t SET a = 1 WHERE id = r.id; END LOOP; EXCEPTION WHEN others THEN TRUNCATE t; END $$", "TABLE_LOCK_DDL"},
		{"DO $$ BEGIN EXECUTE 'DROP TABLE t'; END $$", "TABLE_LOCK_DDL"},
		{"DO $$ BEGIN EXECUTE format('ALTER TABLE %I ADD c int', x); END $$", "TABLE_LOCK_DDL"},
		{"DO $$ BEGIN EXECUTE 'DELETE FROM t'; END $$", "UNQUALIFIED_BULK_MUTATION"},
		{"DO $$ BEGIN EXECUTE 'DELETE FROM t ' || cond; END $$", ""},
		{"DO $$ BEGIN RAISE NOTICE 'DROP TABLE t'; END $$", ""},
		{"DO $a$ BEGIN EXECUTE 'DO $b$ BEGIN DROP TABLE t; END $b$'; END $a$", "TABLE_LOCK_DDL"},
		{"DO", ""},
		{"DO $$ $$", ""},
	} {
		if got := hazardTypes(gk.Inspect(c.sql)); got != c.want {
			t.Errorf("%q: got [%s], want [%s]", c.sql, got, c.want)
		}
	}
	hz := gk.Inspect("SELECT 1;\nDO $$\nBEGIN\n  DROP TABLE t;\nEND $$")
	if len(hz) != 1 || hz[0].Line != 4 || hz[0].StatementIndex != 2 {
		t.Errorf("DO hazard location: %+v", hz)
	}
	// BEGIN and END in a DO block are not transaction control.
	s := NewSessionState()
	s.ApplySQL("DO $$ BEGIN SET lock_timeout = '3s'; END $$")
	if d, ok := s.EffectiveLockTimeout(); s.InTransaction || !ok || d != 3*time.Second {
		t.Errorf("state after DO: %+v", s)
	}
}

func TestStartupLockTimeout(t *testing.T) {
	for _, c := range []struct {
		params map[string]string
		want   time.Duration
		ok     bool
	}{
		{map[string]string{"lock_timeout": "2s"}, 2 * time.Second, true},
		{map[string]string{"options": "-c lock_timeout=2s"}, 2 * time.Second, true},
		{map[string]string{"options": `-c search_path=a\ b --lock-timeout=1500`}, 1500 * time.Millisecond, true},
		{map[string]string{"options": "-clock_timeout=2s", "lock_timeout": "0"}, 0, true},
		{map[string]string{"options": "-c"}, 0, false},
		{map[string]string{"user": "x"}, 0, false},
	} {
		s := NewSessionState()
		s.ApplyStartupOptions(c.params)
		if d, ok := s.EffectiveLockTimeout(); d != c.want || ok != c.ok {
			t.Errorf("%v: got %v %v", c.params, d, ok)
		}
	}
	// RESET, DEFAULT and DISCARD ALL go back to the startup value, not to none.
	gk := New(true)
	s := NewSessionState()
	s.ApplyStartupOptions(map[string]string{"lock_timeout": "2s"})
	for _, back := range []string{"RESET lock_timeout", "SET lock_timeout TO DEFAULT", "DISCARD ALL"} {
		if hz := gk.InspectWithSession("SET lock_timeout = 0; "+back+"; DROP TABLE t", s); len(hz) != 0 {
			t.Errorf("%s: %v", back, hz)
		}
	}
}

func TestPolicyRejectsTypos(t *testing.T) {
	for _, body := range []string{
		`{"block_severty": "WARNING"}`,
		`{"disabled_rules": ["VACUUM"]}`,
		`{} {}`,
	} {
		p := filepath.Join(t.TempDir(), "p.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPolicyFile(p); err == nil {
			t.Errorf("%s: accepted", body)
		}
	}
}

// 200,000 nested parentheses took minutes when each pair was a full scan.
func TestDeepParenthesesAreLinear(t *testing.T) {
	const n = 200_000
	sql := "DELETE FROM t WHERE " + strings.Repeat("(", n) + "1=1" + strings.Repeat(")", n)
	start := time.Now()
	if got := hazardTypes(New(true).Inspect(sql)); got != "UNQUALIFIED_BULK_MUTATION" {
		t.Fatalf("got [%s]", got)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestStripOuterParens(t *testing.T) {
	for in, want := range map[string]string{
		"(a)": "a", "((a))": "a", "(a)(b)": "(a)(b)", "((a)(b))": "(a)(b)",
		"((a)": "((a)", "(a))": "(a))", "()": "", "a": "a", "(((a)b))": "(a)b",
	} {
		var sb strings.Builder
		for _, tok := range stripOuterParens(lexTokens(in)) {
			sb.WriteString(tok.Raw)
		}
		if sb.String() != want {
			t.Errorf("%q: got %q, want %q", in, sb.String(), want)
		}
	}
}
