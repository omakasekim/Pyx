package gatekeeper

import (
	"strings"
	"testing"
)

var fuzzSeeds = []string{
	"ALTER TABLE users ADD COLUMN phone VARCHAR(20);",
	"REINDEX (",
	"DO $$ <<l>> BEGIN IF a THEN EXECUTE format('DROP TABLE %I', x); ELSE PERFORM set_config('lock_timeout', E'\\x30', true); END IF; END $$ LANGUAGE plpgsql",
	"BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE t ADD c int; COMMIT;",
	"WITH a AS (DELETE FROM t RETURNING *) SELECT * FROM a",
	"DELETE FROM t WHERE 1=1 OR 'a'='a'",
	"SELECT $tag$ ; DROP DATABASE x $tag$, E'\\' ; ', \"q\"\"x\" /* /* */ */ -- c\n",
	"EXPLAIN (ANALYZE) PREPARE p AS UPDATE t SET a = $1",
	"BEGIN; SAVEPOINT s; SET lock_timeout = 5; ROLLBACK TO s; RELEASE s; COMMIT AND CHAIN",
	"VACUUM (FULL) t; CREATE INDEX i ON t(c); DROP SCHEMA s CASCADE",
	"MERGE INTO t USING s ON true WHEN MATCHED AND CASE WHEN a THEN b END THEN UPDATE SET x = 1 WHEN NOT MATCHED BY SOURCE THEN DELETE RETURNING *",
	"WITH m AS (MERGE INTO ONLY a.t AS x USING (SELECT 1) s ON 1 = 0 WHEN NOT MATCHED THEN DO NOTHING RETURNING 1) SELECT 1",
	"COPY (DELETE FROM t RETURNING *) TO PROGRAM 'x'; COPY BINARY t (a, b) FROM U&'/f' WITH (FORMAT csv); COPY t FROM STDIN",
	"SET lock_timeout = '2s'; ROLLBACK; SET LOCAL lock_timeout = 1; BEGIN; COMMIT AND CHAIN; ABORT; ALTER TABLE t ADD c int",
}

// FuzzInspect feeds hostile SQL to the lexer, session tracker and every rule.
// It checks that nothing panics, that inspection never changes the caller's
// session, and that whitespace and comments between tokens never change the
// verdict.
func FuzzInspect(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	gk := New(true)
	f.Fuzz(func(t *testing.T, sql string) {
		session := NewSessionState()
		session.ApplySQL("BEGIN; SAVEPOINT a; SET LOCAL lock_timeout = '1s'")
		before := session.Clone()
		hazards := gk.InspectWithSession(sql, session)
		if session.InTransaction != before.InTransaction ||
			session.HasLocalLockTimeout != before.HasLocalLockTimeout ||
			len(session.savepoints) != len(before.savepoints) {
			t.Fatalf("InspectWithSession mutated caller session")
		}
		_ = gk.BuildReport(sql, "fuzz")
		session.ApplySQL(sql)
		if session.implicit {
			t.Fatalf("ApplySQL left an implicit block open")
		}
		// MERGE and COPY hazards always name what they act on.
		for _, h := range hazards {
			if h.Type == HazardUnqualifiedMutation && h.Table == "" {
				t.Fatalf("bulk-mutation hazard without a table: %+v", h)
			}
			if (h.Type == HazardCopyProgram || h.Type == HazardCopyServerFile) && h.Severity == "" {
				t.Fatalf("COPY hazard without severity: %+v", h)
			}
		}
		// A statement that is not COPY can never yield a COPY hazard.
		if len(hazards) > 0 && !strings.Contains(strings.ToUpper(sql), "COPY") {
			for _, h := range hazards {
				if h.Type == HazardCopyProgram || h.Type == HazardCopyServerFile {
					t.Fatalf("COPY hazard for non-COPY input %q", sql)
				}
			}
		}

		// Re-join the tokens with different separators: the verdict must not move.
		stmts := LexStatements(sql)
		if len(stmts) == 0 || strings.ContainsAny(sql, "$'\"") {
			return // string and identifier tokens do not round-trip through Raw
		}
		var b1, b2 strings.Builder
		for _, st := range stmts {
			for _, tok := range st.Tokens {
				b1.WriteString(tok.Raw)
				b1.WriteString(" ")
				b2.WriteString(tok.Raw)
				b2.WriteString("\v/* x */\n")
			}
			b1.WriteString(";")
			b2.WriteString(";")
		}
		v1, _ := gk.ShouldBlock(gk.Inspect(b1.String()))
		v2, _ := gk.ShouldBlock(gk.Inspect(b2.String()))
		if v1 != v2 {
			t.Fatalf("verdict changed with separators: %q=%v %q=%v", b1.String(), v1, b2.String(), v2)
		}
		_ = hazards
	})
}

func BenchmarkInspect(b *testing.B) {
	gk := New(true)
	queries := []string{
		"SELECT id, email FROM users WHERE id = $1",
		"UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND tenant = 'acme'",
		"BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD COLUMN note text; COMMIT;",
		"WITH moved AS (DELETE FROM queue WHERE run_at < now() RETURNING *) INSERT INTO done SELECT * FROM moved",
		strings.Repeat("INSERT INTO events (kind, payload) VALUES ('click', '{\"x\": 1}');\n", 50),
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, q := range queries {
			_ = gk.InspectWithSession(q, nil)
		}
	}
}
