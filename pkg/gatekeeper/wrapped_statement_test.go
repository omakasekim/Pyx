package gatekeeper

import "testing"

// EXPLAIN ANALYZE executes the explained statement, and PREPARE ... AS stores a statement
// that a later EXECUTE runs, so the wrapped statement must be inspected like a bare one.
func TestGatekeeperInspectsStatementsWrappedByExplainAnalyzeAndPrepare(t *testing.T) {
	gk := New(true)
	cases := []struct {
		sql  string
		want HazardType
	}{
		{"EXPLAIN ANALYZE DELETE FROM users", HazardUnqualifiedMutation},
		{"EXPLAIN ANALYSE DELETE FROM users", HazardUnqualifiedMutation},
		{"explain analyze verbose update users set active = false", HazardUnqualifiedMutation},
		{"EXPLAIN VERBOSE ANALYZE DELETE FROM users", HazardUnqualifiedMutation},
		{"EXPLAIN (ANALYZE) DELETE FROM users WHERE 1=1", HazardUnqualifiedMutation},
		{"EXPLAIN (ANALYZE true, BUFFERS) UPDATE users SET a = 1", HazardUnqualifiedMutation},
		{"EXPLAIN (FORMAT JSON, ANALYZE on) DELETE FROM users", HazardUnqualifiedMutation},
		{"EXPLAIN ANALYZE WITH gone AS (DELETE FROM users RETURNING id) SELECT count(*) FROM gone", HazardUnqualifiedMutation},
		{"PREPARE purge AS DELETE FROM users", HazardUnqualifiedMutation},
		{"PREPARE purge (int) AS UPDATE users SET tier = $1", HazardUnqualifiedMutation},
		{"PREPARE purge(int, text) AS DELETE FROM users WHERE true", HazardUnqualifiedMutation},
		{"SELECT 1; EXPLAIN ANALYZE DELETE FROM users", HazardUnqualifiedMutation},
	}
	for _, tc := range cases {
		block, h := gk.ShouldBlock(gk.Inspect(tc.sql))
		if !block || h.Type != tc.want {
			t.Errorf("%q: got block=%v type=%q, want block=true type=%q", tc.sql, block, h.Type, tc.want)
		}
	}
}

// Plain EXPLAIN only plans the statement, and qualified wrapped statements are safe.
func TestGatekeeperAllowsNonExecutingOrQualifiedWrappedStatements(t *testing.T) {
	gk := New(true)
	safe := []string{
		"EXPLAIN DELETE FROM users",
		"EXPLAIN VERBOSE UPDATE users SET a = 1",
		"EXPLAIN (ANALYZE false) DELETE FROM users",
		"EXPLAIN (ANALYZE off, COSTS) DELETE FROM users",
		"EXPLAIN (COSTS, FORMAT JSON) DELETE FROM users",
		"EXPLAIN ANALYZE DELETE FROM users WHERE id = 42",
		"EXPLAIN ANALYZE SELECT * FROM users",
		"PREPARE one_user (int) AS DELETE FROM users WHERE id = $1",
		"PREPARE q AS SELECT * FROM users",
		"EXPLAIN",
		"PREPARE",
		"EXPLAIN ANALYZE",
		"PREPARE p AS",
	}
	for _, sql := range safe {
		if block, h := gk.ShouldBlock(gk.Inspect(sql)); block {
			t.Errorf("%q: unexpectedly blocked with %s", sql, h.Type)
		}
	}
}
