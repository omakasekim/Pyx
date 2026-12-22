package gatekeeper

import (
	"testing"
	"time"
)

// pipeline applies stmts as Executes before one Sync; fail >= 0 marks the
// statement PostgreSQL reported an error for.
func pipeline(s *SessionState, fail int, stmts ...string) {
	for i, sql := range stmts {
		if i == fail {
			s.FailStatement()
			break
		}
		s.ApplyPipelineStatement(sql)
	}
	if fail == len(stmts) {
		s.FailStatement() // e.g. a deferred constraint failing at the commit
	}
	s.EndPipeline()
}

// Expected values were checked against PostgreSQL 17 (see e2e/).
func TestPipelineImplicitTransaction(t *testing.T) {
	cases := []struct {
		name    string
		prelude string
		stmts   []string
		fail    int
		want    time.Duration
		set     bool
	}{
		{"set alone", "", []string{"SET lock_timeout = '2s'"}, -1, 2 * time.Second, true},
		{"set then rollback", "", []string{"SET lock_timeout = '2s'", "ROLLBACK"}, -1, 0, false},
		{"set then abort", "", []string{"SET lock_timeout = '2s'", "ABORT"}, -1, 0, false},
		{"set then commit", "", []string{"SET lock_timeout = '2s'", "COMMIT"}, -1, 2 * time.Second, true},
		{"set then error", "", []string{"SET lock_timeout = '2s'", "SELECT 1/0"}, 1, 0, false},
		{"set, begin, rollback", "", []string{"SET lock_timeout = '2s'", "BEGIN", "ROLLBACK"}, -1, 0, false},
		{"set local ends at sync", "", []string{"SET LOCAL lock_timeout = '2s'", "SELECT 1"}, -1, 0, false},
		{"rollback then set", "", []string{"ROLLBACK", "SET lock_timeout = '2s'"}, -1, 2 * time.Second, true},
		{"reset, commit, error", "SET lock_timeout = '2s'", []string{"RESET lock_timeout", "COMMIT", "SELECT 1/0"}, 2, 0, false},
		{"reset then error", "SET lock_timeout = '2s'", []string{"RESET lock_timeout", "SELECT 1/0"}, 1, 2 * time.Second, true},
		{"error at sync", "", []string{"SET lock_timeout = '2s'"}, 1, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSessionState()
			if tc.prelude != "" {
				s.ApplySQL(tc.prelude)
			}
			pipeline(s, tc.fail, tc.stmts...)
			got, set := s.EffectiveLockTimeout()
			if set != tc.set || got != tc.want {
				t.Fatalf("lock_timeout = %v (set %v), want %v (set %v)", got, set, tc.want, tc.set)
			}
			if s.InTransaction || s.implicit {
				t.Fatalf("pipeline left a block open: %+v", s)
			}
		})
	}
}

func TestPipelineSetLocalCoversLaterExecute(t *testing.T) {
	s := NewSessionState()
	s.ApplyPipelineStatement("SET LOCAL lock_timeout = '2s'")
	if d, ok := s.EffectiveLockTimeout(); !ok || d != 2*time.Second {
		t.Fatalf("SET LOCAL inside pipeline not in force before Sync: %v %v", d, ok)
	}
	g := New(true)
	if hz := g.InspectWithSession("ALTER TABLE t ADD COLUMN c int", s); len(hz) != 0 {
		t.Fatalf("DDL after SET LOCAL in the same pipeline flagged: %v", hz)
	}
	s.EndPipeline()
	if _, ok := s.EffectiveLockTimeout(); ok {
		t.Fatal("SET LOCAL survived Sync")
	}
}

func TestPipelineErrorInExplicitBlockKeepsSettingsUntilRollback(t *testing.T) {
	s := NewSessionState()
	pipeline(s, 2, "BEGIN", "SET lock_timeout = '2s'", "SELECT 1/0")
	if !s.InTransaction || !s.TxFailed {
		t.Fatalf("block not aborted: %+v", s)
	}
	s.ApplySQL("ROLLBACK")
	if _, ok := s.EffectiveLockTimeout(); ok {
		t.Fatal("ROLLBACK of aborted block kept SET")
	}
}

func TestSimpleMessageFailureAfterCommit(t *testing.T) {
	s := NewSessionState()
	s.ApplySQL("SET lock_timeout = '2s'")
	stmts := LexStatements("RESET lock_timeout; COMMIT; SELECT 1/0")
	s.BeginMessage(len(stmts))
	s.ApplyTokens(stmts[0].Tokens)
	s.ApplyTokens(stmts[1].Tokens)
	s.FailStatement()
	s.EndMessage()
	if _, ok := s.EffectiveLockTimeout(); ok {
		t.Fatal("error after COMMIT brought back the RESET lock_timeout")
	}
}
