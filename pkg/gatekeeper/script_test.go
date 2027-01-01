package gatekeeper

import "testing"

func TestPsqlScripts(t *testing.T) {
	gk := New(true)
	for _, c := range []struct {
		name, script, want string
		line               int
	}{
		{"byte-order mark", "\ufeffDROP TABLE t;\n", "TABLE_LOCK_DDL", 1},
		{"meta-command first", "\\set ON_ERROR_STOP on\r\nDROP TABLE t;\n", "TABLE_LOCK_DDL", 2},
		{"meta-command that runs the query", "SELECT 1 \\gset\nDROP TABLE t;\n", "TABLE_LOCK_DDL", 2},
		{"meta-command inside a statement", "DELETE FROM t\n\\echo x\nWHERE id = 1;\n", "", 0},
		{"separator", `SELECT 1\; DROP TABLE t;`, "TABLE_LOCK_DDL", 1},
		{"COPY data", "COPY n (a) FROM stdin;\nit's\n\\.\n\nDROP TABLE t;\n", "TABLE_LOCK_DDL", 5},
		{"COPY data that looks like SQL", "COPY n FROM STDIN WITH (FORMAT csv);\r\nDROP TABLE t;\r\n\\.\r\nSELECT 1;\n", "", 0},
		{"client-side copy", "\\copy n from stdin\nit's\n\\.\nDROP TABLE t;\n", "TABLE_LOCK_DDL", 4},
		{"backslash in a literal", "SELECT '\\', E'\\\\'; DROP TABLE t;", "TABLE_LOCK_DDL", 1},
	} {
		rep := gk.BuildReport(c.script, c.name)
		if got := hazardTypes(rep.Hazards); got != c.want || (c.line > 0 && rep.Hazards[0].Line != c.line) {
			t.Errorf("%s: got [%s] %+v, want [%s] on line %d", c.name, got, rep.Hazards, c.want, c.line)
		}
	}
	// On the wire COPY data arrives in CopyData messages, so what follows the
	// COPY in the query text is SQL.
	if got := hazardTypes(gk.Inspect("COPY n FROM STDIN;\nDROP TABLE t; SELECT '\n\\.\n'")); got != "TABLE_LOCK_DDL" {
		t.Errorf("wire query: got [%s]", got)
	}
}
