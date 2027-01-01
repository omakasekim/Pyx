package gatekeeper

import (
	"strings"
	"testing"
	"time"
)

// Each statement was run on PostgreSQL 16 and did what the rule is there to
// stop, or (the ones that want nothing) did not.
func TestStatementForms(t *testing.T) {
	const bounded = "SET lock_timeout = '2s'; "
	const mutation = "UNQUALIFIED_BULK_MUTATION"
	gk := New(true)
	for _, c := range []struct{ sql, want string }{
		// Writable CTEs
		{"(WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d)", mutation},
		{"COPY ((WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d)) TO STDOUT", mutation},
		{"CREATE TABLE old AS WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d", mutation},
		{"CREATE TEMP TABLE IF NOT EXISTS old (a) ON COMMIT DROP AS (WITH d AS (UPDATE t SET a = 1 RETURNING *) SELECT * FROM d)", mutation},
		{"CREATE TABLE old AS WITH d AS (DELETE FROM t WHERE a < 3 RETURNING *) SELECT * FROM d", ""},
		{"CREATE TABLE t (a int GENERATED ALWAYS AS (b + 1) STORED)", ""},
		{"WITH RECURSIVE r(x) AS (SELECT 1) SEARCH DEPTH FIRST BY x SET ord DELETE FROM t", mutation},
		{"WITH RECURSIVE r(x) AS (SELECT 1) CYCLE x SET c USING p, d AS (DELETE FROM t RETURNING *) SELECT 1", mutation},
		{"WITH RECURSIVE r(x) AS (SELECT 1) SEARCH DEPTH FIRST BY x SET", ""},
		// ONLY (name) and name *
		{"DELETE FROM ONLY (t)", mutation},
		{"UPDATE ONLY (public.t) SET a = 2", mutation},
		{"UPDATE ONLY (t) SET a = 2 WHERE id = 1", ""},
		{"MERGE INTO ONLY (t) USING u ON true WHEN MATCHED THEN DELETE", mutation},
		{bounded + "ALTER TABLE t * ALTER COLUMN a TYPE bigint", "TABLE_REWRITE_DDL"},
		{bounded + "ALTER TABLE ONLY (t) ALTER COLUMN a TYPE bigint", "TABLE_REWRITE_DDL"},
		{bounded + `ALTER TABLE t ADD c float DEFAULT "random"()`, "TABLE_REWRITE_DDL"},
		// Options: the last one counts, names may be quoted
		{"VACUUM (FULL off, FULL) t", "VACUUM_FULL"},
		{"VACUUM (FULL, FULL off) t", ""},
		{`VACUUM ("full") t`, "VACUUM_FULL"},
		// Constant predicates
		{"DELETE FROM t WHERE NOT (1 = 0)", mutation},
		{"DELETE FROM t WHERE (1) = (1)", mutation},
		{"DELETE FROM t WHERE '1' = 1", mutation},
		{"DELETE FROM t WHERE (1 = 1) IS TRUE", mutation},
		{"DELETE FROM t WHERE NOT (a = 1 AND FALSE)", mutation},
		{"DELETE FROM t WHERE NOT NULL", ""},
		{"DELETE FROM t WHERE NOT (a = 1)", ""},
		{"DELETE FROM t WHERE a BETWEEN 1 AND 2", ""},
		{"DELETE FROM t WHERE (a) IS NOT NULL", ""},
		{"MERGE INTO t USING u ON NOT (1 = 1) WHEN NOT MATCHED BY SOURCE THEN DELETE", mutation},
		// lock_timeout set to 0 in other places
		{bounded + "(SELECT set_config('lock_timeout', '0', false)); DROP TABLE t", "LOCK_TIMEOUT_DISABLED"},
		{bounded + "EXPLAIN ANALYZE SELECT set_config('lock_timeout', '0', false); DROP TABLE t", "LOCK_TIMEOUT_DISABLED"},
		{bounded + "EXPLAIN SELECT set_config('lock_timeout', '0', false); DROP TABLE t", ""},
		{bounded + "COPY (SELECT set_config('lock_timeout', '0', false)) TO STDOUT; DROP TABLE t", "LOCK_TIMEOUT_DISABLED"},
		{bounded + "CREATE TABLE c AS SELECT set_config('lock_timeout', '0', false); DROP TABLE t", "LOCK_TIMEOUT_DISABLED"},
		{bounded + `SET U&"lock\005ftimeout" = 0; DROP TABLE t`, "LOCK_TIMEOUT_DISABLED"},
		{bounded + `SET U&"lock!+00005ftimeout" UESCAPE '!' = 0; DROP TABLE t`, "LOCK_TIMEOUT_DISABLED"},
		{bounded + `SELECT set_config(U&'lock_timeout', '0', false); DROP TABLE t`, "LOCK_TIMEOUT_DISABLED"},
		{"BEGIN; SET LOCAL lock_timeout = '2s'; PREPARE TRANSACTION 'x'; DROP TABLE t", "TABLE_LOCK_DDL"},
		{"BEGIN; COMMIT; SET lock_timeout = '2s'; ROLLBACK; DROP TABLE t", "TABLE_LOCK_DDL"},
		// Function bodies are one statement and do not run
		{"BEGIN; SET LOCAL lock_timeout = '2s'; CREATE FUNCTION f() RETURNS int BEGIN ATOMIC DELETE FROM u; SELECT CASE WHEN true THEN 1 END; END; DROP TABLE t", ""},
		{"CREATE OR REPLACE PROCEDURE p() BEGIN ATOMIC SELECT 1 case; SELECT 2 AS end; END; DROP TABLE t", "TABLE_LOCK_DDL"},
		{"CREATE FUNCTION f() RETURNS int BEGIN ATOMIC END; DROP TABLE t", "TABLE_LOCK_DDL"},
	} {
		if got := hazardTypes(gk.Inspect(c.sql)); got != c.want {
			t.Errorf("%q: got [%s], want [%s]", c.sql, got, c.want)
		}
	}
	allow := NewWithPolicy(Policy{StrictMode: true, AllowlistedTables: []string{"scratch"}})
	for sql, want := range map[string]string{
		"TRUNCATE scratch, ONLY (users)": "TABLE_LOCK_DDL",
		"TRUNCATE ONLY (scratch)":        "",
		"DELETE FROM ONLY (scratch)":     "",
	} {
		if got := hazardTypes(allow.Inspect(sql)); got != want {
			t.Errorf("allowlist: %q: got [%s], want [%s]", sql, got, want)
		}
	}
}

func TestDoBlockLoopsAndTransactions(t *testing.T) {
	gk := New(true)
	for _, c := range []struct{ body, want string }{
		{"FOR r IN DELETE FROM t RETURNING * LOOP NULL; END LOOP;", "UNQUALIFIED_BULK_MUTATION"},
		{"FOR r IN EXECUTE 'DELETE FROM t RETURNING *' LOOP NULL; END LOOP;", "UNQUALIFIED_BULK_MUTATION"},
		{"FOR i IN 1..3 LOOP NULL; END LOOP;", ""},
		{"EXECUTE ('DELETE FROM t');", "UNQUALIFIED_BULK_MUTATION"},
		{"EXECUTE ('DELETE FROM t ' || cond);", ""},
		// COMMIT ends SET LOCAL, ROLLBACK undoes SET
		{"SET LOCAL lock_timeout = '2s'; DROP TABLE a; COMMIT; DROP TABLE b;", "TABLE_LOCK_DDL"},
		{"SET lock_timeout = '2s'; DROP TABLE a; COMMIT; DROP TABLE b;", ""},
		{"SET lock_timeout = '2s'; ROLLBACK; DROP TABLE b;", "TABLE_LOCK_DDL"},
		{"SET lock_timeout = '2s'; COMMIT; SET lock_timeout = '3s'; ROLLBACK; DROP TABLE b;", ""},
	} {
		if got := hazardTypes(gk.Inspect("DO $$ BEGIN " + c.body + " END $$")); got != c.want {
			t.Errorf("%q: got [%s], want [%s]", c.body, got, c.want)
		}
	}
}

// PostgreSQL 16 reads 1_000_000 as a million milliseconds; Pyx read 1 ms, which
// passed the policy maximum.
func TestTimeoutNumberFormats(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"1_000_000": 1000 * time.Second,
		"0x7530":    30 * time.Second,
		"0b11":      3 * time.Millisecond,
		"2000":      2 * time.Second,
		"1e3":       time.Second,
	} {
		s := NewSessionState()
		s.ApplySQL("SET lock_timeout = " + in)
		if d, ok := s.EffectiveLockTimeout(); d != want || !ok {
			t.Errorf("%s: got %v %v, want %v", in, d, ok, want)
		}
	}
	gk := NewWithPolicy(Policy{StrictMode: true, MaxLockTimeout: "5s"})
	if got := hazardTypes(gk.Inspect("SET lock_timeout = 1_000_000")); got != "LOCK_TIMEOUT_EXCEEDED" {
		t.Errorf("got [%s]", got)
	}
}

// DISCARD ALL is committed at once, also in a pipeline that fails later.
func TestDiscardAllSurvivesPipelineError(t *testing.T) {
	s := NewSessionState()
	s.ApplySQL("SET lock_timeout = '2s'")
	s.ApplyPipelineStatement("DISCARD ALL")
	s.FailStatement()
	s.EndPipeline()
	if d, ok := s.EffectiveLockTimeout(); ok {
		t.Fatalf("lock_timeout %v still counts as set", d)
	}
}

func TestNestedPredicatesAreBounded(t *testing.T) {
	const n = 50_000
	start := time.Now()
	New(true).Inspect("DELETE FROM t WHERE " + strings.Repeat("NOT (a OR ", n) + "b" + strings.Repeat(")", n))
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
}
