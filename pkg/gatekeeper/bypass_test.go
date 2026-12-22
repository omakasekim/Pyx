package gatekeeper

import "testing"

// Each statement here runs a hazardous operation on PostgreSQL but was reported
// clean by Pyx 0.3.1.
func TestGatekeeperClosesLexerAndSessionBypasses(t *testing.T) {
	gk := New(true)
	cases := []struct {
		name string
		sql  string
		want HazardType
	}{
		// PostgreSQL's scanner treats vertical tab as whitespace, so these are
		// DROP DATABASE and DELETE FROM to the server.
		{"vertical tab between keywords", "DROP\vDATABASE prod", HazardDropDatabaseOrSchema},
		{"vertical tab in mutation", "DELETE\vFROM users", HazardUnqualifiedMutation},

		// A CTE body may carry its own WITH list in front of a data-modifying statement.
		{"CTE body with inner WITH", "WITH a AS (WITH b AS (SELECT 1) DELETE FROM users RETURNING 1) SELECT 1", HazardUnqualifiedMutation},
		{"EXPLAIN ANALYZE CTE body with inner WITH", "EXPLAIN ANALYZE WITH a AS (WITH b AS (SELECT 1) UPDATE users SET x = 1 RETURNING 1) SELECT 1", HazardUnqualifiedMutation},

		// ROLLBACK undoes a plain SET made inside the transaction, so the DDL
		// afterwards runs without any lock_timeout.
		{"SET rolled back", "BEGIN; SET lock_timeout = '2s'; ROLLBACK; ALTER TABLE users ADD COLUMN x int", HazardTableLockDDL},
		{"SET aborted", "START TRANSACTION; SET SESSION lock_timeout = '2s'; ABORT; DROP TABLE users", HazardTableLockDDL},
		{"set_config rolled back", "BEGIN; SELECT set_config('lock_timeout', '2s', false); ROLLBACK; TRUNCATE users", HazardTableLockDDL},
		{"SET rolled back to savepoint", "BEGIN; SAVEPOINT s1; SET lock_timeout = '2s'; ROLLBACK TO SAVEPOINT s1; ALTER TABLE users ADD COLUMN x int", HazardTableLockDDL},
		{"SET rolled back to savepoint without keyword", "BEGIN; SAVEPOINT s1; SET lock_timeout = '2s'; ROLLBACK TO s1; LOCK TABLE users", HazardTableLockDDL},
		// One message: the SET before BEGIN joins the block (implicit block), so
		// ROLLBACK undoes it too and no lock_timeout is left.
		{"SET before BEGIN rolled back", "SET lock_timeout = 0; BEGIN; SET lock_timeout = '2s'; ROLLBACK; ALTER TABLE users ADD COLUMN x int", HazardTableLockDDL},
	}
	for _, tc := range cases {
		block, h := gk.ShouldBlock(gk.Inspect(tc.sql))
		if !block || h.Type != tc.want {
			t.Errorf("%s: %q: got block=%v type=%q, want %q", tc.name, tc.sql, block, h.Type, tc.want)
		}
	}
}

// Committed, released or still-open settings keep protecting later DDL.
func TestGatekeeperKeepsCommittedLockTimeout(t *testing.T) {
	gk := New(true)
	safe := []string{
		"BEGIN; SET lock_timeout = '2s'; COMMIT; ALTER TABLE users ADD COLUMN x int",
		"BEGIN; SET lock_timeout = '2s'; END; ALTER TABLE users ADD COLUMN x int",
		"BEGIN; SET lock_timeout = '2s'; ALTER TABLE users ADD COLUMN x int",
		"BEGIN; SAVEPOINT s1; SET lock_timeout = '2s'; RELEASE SAVEPOINT s1; ALTER TABLE users ADD COLUMN x int",
		"BEGIN; SAVEPOINT s1; SAVEPOINT s2; SET lock_timeout = '2s'; ROLLBACK TO s2; SET LOCAL lock_timeout = '1s'; ALTER TABLE users ADD COLUMN x int",
		"BEGIN; SET lock_timeout = '2s'; SAVEPOINT s1; ROLLBACK TO SAVEPOINT s1; ALTER TABLE users ADD COLUMN x int",
	}
	for _, sql := range safe {
		if block, h := gk.ShouldBlock(gk.Inspect(sql)); block {
			t.Errorf("%q: unexpectedly blocked with %s", sql, h.Type)
		}
	}

	// A SET committed in an earlier message survives a later BEGIN; ROLLBACK,
	// and a disabled one is restored as disabled.
	s := NewSessionState()
	s.ApplySQL("SET lock_timeout = '2s'")
	if block, h := gk.ShouldBlock(gk.InspectWithSession("BEGIN; ROLLBACK; ALTER TABLE users ADD COLUMN x int", s)); block {
		t.Errorf("committed SET lost across BEGIN; ROLLBACK: %s", h.Type)
	}
	s = NewSessionState()
	s.ApplySQL("SET lock_timeout = 0")
	if block, h := gk.ShouldBlock(gk.InspectWithSession("BEGIN; SET lock_timeout = '2s'; ROLLBACK; ALTER TABLE users ADD COLUMN x int", s)); !block || h.Type != HazardLockTimeoutDisabled {
		t.Errorf("rolled-back SET over a disabled timeout: block=%v type=%q", block, h.Type)
	}
}

// COMMIT of a block PostgreSQL has already aborted is a rollback, so the
// block's SET lock_timeout no longer applies afterwards.
func TestGatekeeperCommitOfFailedBlockRollsBack(t *testing.T) {
	gk := New(true)
	session := NewSessionState()
	session.ApplySQL("BEGIN; SET lock_timeout = '2s'")
	session.TxFailed = true // ReadyForQuery 'E' after a failing statement
	hazards := gk.InspectWithSession("COMMIT; ALTER TABLE users ADD COLUMN x int", session)
	if block, h := gk.ShouldBlock(hazards); !block || h.Type != HazardTableLockDDL {
		t.Fatalf("got block=%v type=%q, want TABLE_LOCK_DDL", block, h.Type)
	}
	// InspectWithSession must not have changed the caller's session.
	if !session.InTransaction || !session.TxFailed {
		t.Fatalf("caller session mutated: %+v", session)
	}
	session.ApplySQL("ROLLBACK")
	if _, ok := session.EffectiveLockTimeout(); ok {
		t.Fatalf("lock_timeout survived ROLLBACK")
	}
}
