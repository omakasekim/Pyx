// Package e2e drives a Pyx proxy in front of a real PostgreSQL server.
//
// The suite is skipped unless PYX_E2E_DSN names a PostgreSQL server in
// key=value form, for example:
//
//	PYX_E2E_DSN="host=127.0.0.1 port=5432 user=pyx password=pyx dbname=pyx sslmode=disable" go test ./...
//
// The role must be able to create tables and should log in with a password,
// so the pre-auth test sees an authentication request. Tests that use psql run
// only when psql is on PATH (or PYX_E2E_PSQL names it).
package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/omakasekim/Pyx/pkg/protocol"
	"github.com/omakasekim/Pyx/pkg/proxy"
)

var (
	directDSN string
	proxyDSN  string
	proxyAddr string
)

func TestMain(m *testing.M) {
	directDSN = os.Getenv("PYX_E2E_DSN")
	if directDSN == "" {
		fmt.Println("e2e: PYX_E2E_DSN not set; skipping the PostgreSQL end-to-end suite")
		os.Exit(0)
	}
	cfg, err := pgconn.ParseConfig(directDSN)
	if err != nil {
		fmt.Println("e2e: bad PYX_E2E_DSN:", err)
		os.Exit(2)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := proxy.NewServer(proxy.Config{
		ListenAddr: "127.0.0.1:0",
		TargetAddr: net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))),
		StrictMode: true,
	})
	go func() { _ = srv.Start(ctx) }()
	select {
	case <-srv.Ready():
	case <-time.After(5 * time.Second):
		fmt.Println("e2e: proxy did not start")
		os.Exit(2)
	}
	proxyAddr = srv.Addr().String()
	host, port, _ := net.SplitHostPort(proxyAddr)
	proxyDSN = directDSN + " host=" + host + " port=" + port
	code := m.Run()
	cancel()
	_ = srv.Close()
	os.Exit(code)
}

func connect(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// mustExec runs sql through the simple query protocol.
func mustExec(t *testing.T, c *pgx.Conn, sql string) {
	t.Helper()
	if err := simple(c, sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func simple(c *pgx.Conn, sql string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, err := c.PgConn().Exec(ctx, sql).ReadAll()
	return err
}

// pyxBlocked reports whether err is a refusal written by Pyx with the given SQLSTATE.
func pyxBlocked(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code && strings.Contains(pgErr.Message, "Pyx")
}

func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func showLockTimeout(t *testing.T, c *pgx.Conn) string {
	t.Helper()
	var v string
	if err := c.QueryRow(ctxT(t), "SHOW lock_timeout", pgx.QueryExecModeSimpleProtocol).Scan(&v); err != nil {
		t.Fatalf("SHOW lock_timeout: %v", err)
	}
	return v
}

// table creates a fresh table on the server directly and drops it afterwards.
func table(t *testing.T, name, cols string) {
	t.Helper()
	d := connect(t, directDSN)
	mustExec(t, d, fmt.Sprintf("DROP TABLE IF EXISTS %s; CREATE TABLE %s (%s)", name, name, cols))
	t.Cleanup(func() {
		d := connect(t, directDSN)
		_ = simple(d, "DROP TABLE IF EXISTS "+name)
	})
}

const lockingDDL = "ALTER TABLE e2e_lock ADD COLUMN IF NOT EXISTS extra int"

func TestAllowedAndBlockedStatements(t *testing.T) {
	table(t, "e2e_users", "id int primary key, name text")
	c := connect(t, proxyDSN)
	ctx := ctxT(t)

	if _, err := c.Exec(ctx, "INSERT INTO e2e_users VALUES ($1, $2), ($3, $4)", 1, "alice", 2, "bob"); err != nil {
		t.Fatalf("parameterised INSERT: %v", err)
	}
	mustExec(t, c, "UPDATE e2e_users SET name = 'bobby' WHERE id = 2")
	var n int
	if err := c.QueryRow(ctx, "SELECT count(*) FROM e2e_users WHERE id > $1", 0).Scan(&n); err != nil || n != 2 {
		t.Fatalf("SELECT through proxy: n=%d err=%v", n, err)
	}

	for _, sql := range []string{
		"DELETE FROM e2e_users",
		"UPDATE e2e_users SET name = 'x'",
		"TRUNCATE e2e_users",
		"DROP TABLE e2e_users",
		"SELECT 1; DROP TABLE e2e_users",
	} {
		// Both protocols must refuse it.
		if err := simple(c, sql); err == nil || pgCode(err) == "" || !strings.Contains(err.Error(), "Pyx") {
			t.Errorf("simple %q: want Pyx refusal, got %v", sql, err)
		}
		if !strings.Contains(sql, ";") {
			if _, err := c.Exec(ctx, sql, pgx.QueryExecModeExec); err == nil || !strings.Contains(err.Error(), "Pyx") {
				t.Errorf("extended %q: want Pyx refusal, got %v", sql, err)
			}
		}
	}
	// The connection still works and nothing was removed.
	if err := c.QueryRow(ctx, "SELECT count(*) FROM e2e_users").Scan(&n); err != nil || n != 2 {
		t.Fatalf("after refusals: n=%d err=%v", n, err)
	}
}

func TestMerge(t *testing.T) {
	table(t, "e2e_target", "id int primary key, v text")
	table(t, "e2e_source", "id int primary key, v text")
	d := connect(t, directDSN)
	mustExec(t, d, "INSERT INTO e2e_target VALUES (1,'a'),(2,'b'); INSERT INTO e2e_source VALUES (2,'B'),(3,'C')")
	c := connect(t, proxyDSN)

	mustExec(t, c, `MERGE INTO e2e_target t USING e2e_source s ON t.id = s.id
		WHEN MATCHED THEN UPDATE SET v = s.v
		WHEN NOT MATCHED THEN INSERT VALUES (s.id, s.v)`)
	var got string
	if err := d.QueryRow(ctxT(t), "SELECT string_agg(id || v, ',' ORDER BY id) FROM e2e_target").Scan(&got); err != nil || got != "1a,2B,3C" {
		t.Fatalf("keyed MERGE result %q err %v", got, err)
	}

	for _, sql := range []string{
		"MERGE INTO e2e_target t USING e2e_source s ON true WHEN MATCHED THEN DELETE",
		"MERGE INTO e2e_target t USING e2e_source s ON 1 = 1 WHEN MATCHED THEN UPDATE SET v = 'z'",
		"WITH x AS (SELECT 1) MERGE INTO e2e_target t USING e2e_source s ON true WHEN MATCHED THEN DELETE",
	} {
		if err := simple(c, sql); err == nil || !strings.Contains(err.Error(), "Pyx") {
			t.Errorf("%q: want Pyx refusal, got %v", sql, err)
		}
	}
	if err := d.QueryRow(ctxT(t), "SELECT string_agg(id || v, ',' ORDER BY id) FROM e2e_target").Scan(&got); err != nil || got != "1a,2B,3C" {
		t.Fatalf("after refused MERGE: %q err %v", got, err)
	}
}

func TestCopyRoundTrip(t *testing.T) {
	table(t, "e2e_copy", "id int, name text, note text")
	c := connect(t, proxyDSN)
	ctx := ctxT(t)

	var in bytes.Buffer
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&in, "%d\tname-%d\tline with \\t tab and \\\\ backslash %d\n", i, i, i)
	}
	tag, err := c.PgConn().CopyFrom(ctx, bytes.NewReader(in.Bytes()), "COPY e2e_copy FROM STDIN")
	if err != nil || tag.RowsAffected() != 5000 {
		t.Fatalf("COPY FROM STDIN: %v rows=%d", err, tag.RowsAffected())
	}
	var out bytes.Buffer
	tag, err = c.PgConn().CopyTo(ctx, &out, "COPY (SELECT * FROM e2e_copy ORDER BY id) TO STDOUT")
	if err != nil || tag.RowsAffected() != 5000 {
		t.Fatalf("COPY TO STDOUT: %v rows=%d", err, tag.RowsAffected())
	}
	if !bytes.Equal(in.Bytes(), out.Bytes()) {
		t.Fatalf("COPY round trip changed the data: %d bytes in, %d out", in.Len(), out.Len())
	}

	// Binary format via pgx.CopyFrom.
	rows := [][]any{{10001, "x", nil}, {10002, "y", "z"}}
	if n, err := c.CopyFrom(ctx, pgx.Identifier{"e2e_copy"}, []string{"id", "name", "note"}, pgx.CopyFromRows(rows)); err != nil || n != 2 {
		t.Fatalf("binary CopyFrom: %v n=%d", err, n)
	}
}

func TestCopyProgramDenied(t *testing.T) {
	table(t, "e2e_copyp", "v text")
	c := connect(t, proxyDSN)
	for _, sql := range []string{
		"COPY e2e_copyp TO PROGRAM 'cat > /tmp/pyx-e2e'",
		"COPY e2e_copyp FROM PROGRAM 'echo pwned'",
		"copy (select 1) to program 'id'",
	} {
		err := simple(c, sql)
		if !pyxBlocked(err, "42501") {
			t.Errorf("%q: want Pyx 42501, got %v", sql, err)
		}
		_, err = c.Exec(ctxT(t), sql, pgx.QueryExecModeExec)
		if !pyxBlocked(err, "42501") {
			t.Errorf("extended %q: want Pyx 42501, got %v", sql, err)
		}
	}
	var n int
	if err := c.QueryRow(ctxT(t), "SELECT count(*) FROM e2e_copyp").Scan(&n); err != nil || n != 0 {
		t.Fatalf("COPY FROM PROGRAM reached the server: n=%d err=%v", n, err)
	}
}

// Multi-statement simple queries run as one implicit transaction in PostgreSQL;
// Pyx must agree on which SET lock_timeout survives.
func TestSimpleQueryImplicitTransaction(t *testing.T) {
	table(t, "e2e_lock", "id int")
	cases := []struct {
		name    string
		batch   string
		timeout string // what PostgreSQL reports afterwards
		ddlOK   bool   // whether Pyx then lets locking DDL through
	}{
		{"set then rollback", "SET lock_timeout = '2s'; ROLLBACK", "0", false},
		{"set then commit", "SET lock_timeout = '2s'; COMMIT", "2s", true},
		{"set then error", "SET lock_timeout = '2s'; SELECT 1/0", "0", false},
		{"set local then nothing", "SET LOCAL lock_timeout = '2s'; SELECT 1", "0", false},
		{"begin takes earlier set", "SET lock_timeout = '2s'; BEGIN; ROLLBACK", "0", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := connect(t, proxyDSN)
			_ = simple(c, tc.batch)
			if got := showLockTimeout(t, c); got != tc.timeout {
				t.Fatalf("PostgreSQL lock_timeout after %q = %s, want %s", tc.batch, got, tc.timeout)
			}
			err := simple(c, lockingDDL)
			if tc.ddlOK && err != nil {
				t.Fatalf("DDL after %q refused: %v", tc.batch, err)
			}
			if !tc.ddlOK && !pyxBlocked(err, "55P03") {
				t.Fatalf("DDL after %q: want Pyx 55P03, got %v", tc.batch, err)
			}
		})
	}

	t.Run("reset committed before a later error", func(t *testing.T) {
		c := connect(t, proxyDSN)
		mustExec(t, c, "SET lock_timeout = '2s'")
		_ = simple(c, "RESET lock_timeout; COMMIT; SELECT 1/0")
		if got := showLockTimeout(t, c); got != "0" {
			t.Fatalf("PostgreSQL lock_timeout = %s, want 0", got)
		}
		if err := simple(c, lockingDDL); !pyxBlocked(err, "55P03") {
			t.Fatalf("DDL with lock_timeout reset: want Pyx 55P03, got %v", err)
		}
	})

	t.Run("set local covers ddl in the same message", func(t *testing.T) {
		c := connect(t, proxyDSN)
		mustExec(t, c, "SET LOCAL lock_timeout = '2s'; "+lockingDDL)
	})
}

// runPipeline sends sqls through the extended protocol, all before one Sync,
// and returns the first error PostgreSQL or Pyx reported.
func runPipeline(t *testing.T, c *pgx.Conn, sqls ...string) error {
	t.Helper()
	ctx := ctxT(t)
	p := c.PgConn().StartPipeline(ctx)
	for _, sql := range sqls {
		p.SendQueryParams(sql, nil, nil, nil, nil)
	}
	if err := p.Sync(); err != nil {
		t.Fatalf("pipeline sync: %v", err)
	}
	var first error
	for {
		res, err := p.GetResults()
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if rr, ok := res.(*pgconn.ResultReader); ok {
			if _, err := rr.Close(); err != nil && first == nil {
				first = err
			}
			continue
		}
		if _, ok := res.(*pgconn.PipelineSync); ok {
			break
		}
		if res == nil {
			break
		}
	}
	if err := p.Close(); err != nil && first == nil {
		first = err
	}
	return first
}

// The extended protocol runs everything up to Sync as one implicit
// transaction. Each case checks PostgreSQL's lock_timeout and Pyx's decision.
func TestPipelineImplicitTransaction(t *testing.T) {
	table(t, "e2e_lock", "id int")
	cases := []struct {
		name    string
		prelude string // simple query run first, if any
		stmts   []string
		timeout string
		ddlOK   bool
	}{
		{name: "set then rollback", stmts: []string{"SET lock_timeout = '2s'", "ROLLBACK"}, timeout: "0"},
		{name: "set then abort", stmts: []string{"SET lock_timeout = '2s'", "ABORT"}, timeout: "0"},
		{name: "set then commit", stmts: []string{"SET lock_timeout = '2s'", "COMMIT"}, timeout: "2s", ddlOK: true},
		{name: "set alone", stmts: []string{"SET lock_timeout = '2s'"}, timeout: "2s", ddlOK: true},
		{name: "set then error", stmts: []string{"SET lock_timeout = '2s'", "SELECT 1/0"}, timeout: "0"},
		{name: "set, begin, rollback", stmts: []string{"SET lock_timeout = '2s'", "BEGIN", "ROLLBACK"}, timeout: "0"},
		{name: "set local ends at sync", stmts: []string{"SET LOCAL lock_timeout = '2s'", "SELECT 1"}, timeout: "0"},
		{name: "rollback then set", stmts: []string{"ROLLBACK", "SET lock_timeout = '2s'"}, timeout: "2s", ddlOK: true},
		{name: "commit keeps reset before error", prelude: "SET lock_timeout = '2s'",
			stmts: []string{"RESET lock_timeout", "COMMIT", "SELECT 1/0"}, timeout: "0"},
		{name: "error undoes reset", prelude: "SET lock_timeout = '2s'",
			stmts: []string{"RESET lock_timeout", "SELECT 1/0"}, timeout: "2s", ddlOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := connect(t, proxyDSN)
			if tc.prelude != "" {
				mustExec(t, c, tc.prelude)
			}
			_ = runPipeline(t, c, tc.stmts...)
			if got := showLockTimeout(t, c); got != tc.timeout {
				t.Fatalf("PostgreSQL lock_timeout after %q = %s, want %s", tc.stmts, got, tc.timeout)
			}
			err := simple(c, lockingDDL)
			if tc.ddlOK && err != nil {
				t.Fatalf("DDL after %q refused: %v", tc.stmts, err)
			}
			if !tc.ddlOK && !pyxBlocked(err, "55P03") {
				t.Fatalf("DDL after %q: want Pyx 55P03, got %v", tc.stmts, err)
			}
		})
	}

	t.Run("set local covers ddl in the same pipeline", func(t *testing.T) {
		c := connect(t, proxyDSN)
		if err := runPipeline(t, c, "SET LOCAL lock_timeout = '2s'", lockingDDL); err != nil {
			t.Fatalf("pipeline refused: %v", err)
		}
	})

	t.Run("pgx batch", func(t *testing.T) {
		c := connect(t, proxyDSN)
		b := &pgx.Batch{}
		b.Queue("SET lock_timeout = '2s'")
		b.Queue("ROLLBACK")
		_ = c.SendBatch(ctxT(t), b).Close()
		if got := showLockTimeout(t, c); got != "0" {
			t.Fatalf("lock_timeout after batch = %s", got)
		}
		if err := simple(c, lockingDDL); !pyxBlocked(err, "55P03") {
			t.Fatalf("DDL after rolled-back batch: want Pyx 55P03, got %v", err)
		}
	})
}

// hijack logs in through the proxy with pgconn and returns the raw connection.
func hijack(t *testing.T) (*pgproto3.Frontend, net.Conn) {
	t.Helper()
	pc, err := pgconn.Connect(ctxT(t), proxyDSN)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	hc, err := pc.Hijack()
	if err != nil {
		t.Fatalf("hijack: %v", err)
	}
	t.Cleanup(func() { _ = hc.Conn.Close() })
	_ = hc.Conn.SetDeadline(time.Now().Add(120 * time.Second))
	return hc.Frontend, hc.Conn
}

// untilReady reads messages until ReadyForQuery and returns their types and the
// first error message.
func untilReady(t *testing.T, fe *pgproto3.Frontend) (types string, firstErr *pgproto3.ErrorResponse) {
	t.Helper()
	for {
		msg, err := fe.Receive()
		if err != nil {
			t.Fatalf("receive after %q: %v", types, err)
		}
		switch m := msg.(type) {
		case *pgproto3.ReadyForQuery:
			return types + "Z", firstErr
		case *pgproto3.ErrorResponse:
			if firstErr == nil {
				cp := *m
				firstErr = &cp
			}
			types += "E"
		case *pgproto3.CommandComplete:
			types += "C"
		case *pgproto3.DataRow:
			types += "D"
		case *pgproto3.RowDescription:
			types += "T"
		}
	}
}

// Two simple queries sent back to back: the first fails, the second resets
// lock_timeout. The failure must not bring the old setting back in Pyx.
func TestPipelinedSimpleQueriesAfterError(t *testing.T) {
	table(t, "e2e_lock", "id int")
	fe, _ := hijack(t)
	fe.Send(&pgproto3.Query{String: "SET lock_timeout = '2s'"})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	untilReady(t, fe)
	fe.Send(&pgproto3.Query{String: "SELECT 1/0"})
	fe.Send(&pgproto3.Query{String: "RESET lock_timeout"})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	if got, _ := untilReady(t, fe); got != "EZ" {
		t.Fatalf("first query: %q", got)
	}
	if got, _ := untilReady(t, fe); got != "CZ" {
		t.Fatalf("second query: %q", got)
	}
	fe.Send(&pgproto3.Query{String: lockingDDL})
	_ = fe.Flush()
	got, e := untilReady(t, fe)
	if e == nil || e.Code != "55P03" || !strings.Contains(e.Message, "Pyx") {
		t.Fatalf("DDL after RESET: %q %+v, want Pyx 55P03", got, e)
	}
}

// A refused query queued behind one still running must be answered in order.
func TestBlockedQueryKeepsResponseOrder(t *testing.T) {
	table(t, "e2e_order", "id int")
	fe, _ := hijack(t)
	fe.Send(&pgproto3.Query{String: "SELECT pg_sleep(0.3), 1"})
	fe.Send(&pgproto3.Query{String: "DROP TABLE e2e_order"})
	fe.Send(&pgproto3.Query{String: "SELECT 2"})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"TDCZ", "EZ", "TDCZ"} {
		if got, _ := untilReady(t, fe); got != want {
			t.Fatalf("response %d: %q, want %q", i, got, want)
		}
	}
}

func TestLargeRowRelayed(t *testing.T) {
	const size = 80 << 20
	c := connect(t, proxyDSN)
	var n int
	var tail string
	if err := c.QueryRow(ctxT(t), "SELECT length(s), right(s, 3) FROM (SELECT repeat('x', $1) || 'end' AS s) q", size).Scan(&n, &tail); err != nil {
		t.Fatalf("length query: %v", err)
	}
	var s string
	if err := c.QueryRow(ctxT(t), "SELECT repeat('x', $1) || 'end'", size).Scan(&s); err != nil {
		t.Fatalf("80 MB row: %v", err)
	}
	if len(s) != size+3 || !strings.HasSuffix(s, "xend") {
		t.Fatalf("80 MB row arrived as %d bytes", len(s))
	}
}

// One CopyData message larger than the 64 MB buffered limit is streamed to
// the server after login.
func TestLargeClientCopyData(t *testing.T) {
	const size = 80 << 20
	table(t, "e2e_blob", "v text")
	fe, _ := hijack(t)
	fe.Send(&pgproto3.Query{String: "COPY e2e_blob (v) FROM STDIN"})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	msg, err := fe.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := msg.(*pgproto3.CopyInResponse); !ok {
		t.Fatalf("want CopyInResponse, got %T", msg)
	}
	row := append(bytes.Repeat([]byte("y"), size), '\n')
	fe.Send(&pgproto3.CopyData{Data: row})
	fe.Send(&pgproto3.CopyDone{})
	if err := fe.Flush(); err != nil {
		t.Fatalf("send 80 MB CopyData: %v", err)
	}
	if got, e := untilReady(t, fe); got != "CZ" {
		t.Fatalf("COPY of an 80 MB message: %q %+v", got, e)
	}
	d := connect(t, directDSN)
	var n int
	if err := d.QueryRow(ctxT(t), "SELECT length(v) FROM e2e_blob").Scan(&n); err != nil || n != size {
		t.Fatalf("stored row length %d err %v", n, err)
	}
}

// Before AuthenticationOk, Pyx refuses a client message over 64 KiB without
// forwarding it.
func TestPreAuthCap(t *testing.T) {
	cfg, _ := pgconn.ParseConfig(directDSN)
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	params := map[string]string{"user": cfg.User, "database": cfg.Database}
	if _, err := protocol.BuildStartupPacket(params).WriteTo(conn); err != nil {
		t.Fatal(err)
	}
	p, err := protocol.ReadPacket(conn)
	if err != nil || p.Type != protocol.BackendAuthentication {
		t.Fatalf("want an authentication request, got %v %+v", err, p)
	}
	if code, _ := protocol.ExtractAuthCode(p); code == protocol.AuthOk {
		t.Skip("server trusts this role; no pre-auth phase to test")
	}
	big := &protocol.Packet{Type: protocol.MsgPassword, Payload: append(bytes.Repeat([]byte("x"), 200<<10), 0)}
	_, _ = big.WriteTo(conn)
	for {
		p, err = protocol.ReadPacket(conn)
		if err != nil {
			t.Fatalf("connection closed without an error message: %v", err)
		}
		if p.Type == protocol.BackendErrorResponse {
			break
		}
	}
	f, _ := protocol.ParseErrorResponse(p)
	if f.Code != "08P01" || !strings.Contains(f.Message, "limit") {
		t.Fatalf("pre-auth refusal %+v", f)
	}
	if _, err := protocol.ReadPacket(conn); err == nil {
		t.Fatal("connection stayed open after the refusal")
	}
	// A normal login still works.
	connect(t, proxyDSN)
}

// PostgreSQL 17 and later treat vertical tab as whitespace between tokens, so
// DROP<VT>TABLE runs as a DROP there; PostgreSQL 16 rejects it as a syntax
// error. Pyx treats it as whitespace, which matches 17 and costs nothing on 16
// (it refuses a statement the server would not run anyway).
func TestVerticalTabIsWhitespace(t *testing.T) {
	table(t, "e2e_vt", "id int")
	d := connect(t, directDSN)
	var version int
	if err := d.QueryRow(ctxT(t), "SELECT current_setting('server_version_num')::int").Scan(&version); err != nil {
		t.Fatal(err)
	}
	var n int
	err := d.QueryRow(ctxT(t), "SELECT\v1", pgx.QueryExecModeSimpleProtocol).Scan(&n)
	tx, txErr := d.Begin(ctxT(t))
	if txErr != nil {
		t.Fatal(txErr)
	}
	_, dropErr := tx.Exec(ctxT(t), "DROP\vTABLE\ve2e_vt", pgx.QueryExecModeSimpleProtocol)
	_ = tx.Rollback(ctxT(t))
	if version >= 170000 {
		if err != nil || n != 1 || dropErr != nil {
			t.Fatalf("PostgreSQL %d: SELECT<VT>1 -> %v, DROP<VT>TABLE -> %v; want both to run", version, err, dropErr)
		}
	} else if pgCode(err) != "42601" || pgCode(dropErr) != "42601" {
		t.Fatalf("PostgreSQL %d: SELECT<VT>1 -> %v, DROP<VT>TABLE -> %v; want syntax errors", version, err, dropErr)
	}
	t.Logf("PostgreSQL %d: vertical tab is whitespace: %v", version, err == nil)

	c := connect(t, proxyDSN)
	for _, sql := range []string{"DROP\vTABLE\ve2e_vt", "TRUNCATE\ve2e_vt", "DELETE\vFROM\ve2e_vt"} {
		if err := simple(c, sql); err == nil || !strings.Contains(err.Error(), "Pyx") {
			t.Errorf("%q: want Pyx refusal, got %v", sql, err)
		}
	}
}

func psqlCmd() string {
	if p := os.Getenv("PYX_E2E_PSQL"); p != "" {
		return p
	}
	p, _ := exec.LookPath("psql")
	return p
}

// psql through the proxy: \copy, multi-statement scripts and a refusal.
func TestPsql(t *testing.T) {
	bin := psqlCmd()
	if bin == "" {
		t.Skip("psql not found")
	}
	table(t, "e2e_psql", "id int, v text")
	cfg, _ := pgconn.ParseConfig(directDSN)
	host, port, _ := net.SplitHostPort(proxyAddr)
	if h := os.Getenv("PYX_E2E_PSQL_HOST"); h != "" {
		host = h // psql running somewhere that reaches the proxy by another name
	}
	run := func(stdin, script string) (string, error) {
		cmd := exec.Command(bin, "-X", "-v", "ON_ERROR_STOP=1", "-At",
			"-h", host, "-p", port, "-U", cfg.User, "-d", cfg.Database, "-c", script)
		cmd.Env = append(os.Environ(), "PGPASSWORD="+cfg.Password, "PGSSLMODE=disable")
		cmd.Stdin = strings.NewReader(stdin)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := run("1\tone\n2\ttwo\n", `\copy e2e_psql FROM STDIN`); err != nil {
		t.Fatalf("psql \\copy from: %v\n%s", err, out)
	}
	out, err := run("", `SELECT string_agg(id || v, ',' ORDER BY id) FROM e2e_psql`)
	if err != nil || strings.TrimSpace(out) != "1one,2two" {
		t.Fatalf("psql select: %v %q", err, out)
	}
	out, err = run("", `\copy e2e_psql TO STDOUT`)
	if err != nil || out != "1\tone\n2\ttwo\n" {
		t.Fatalf("psql \\copy to: %v %q", err, out)
	}
	out, err = run("", "DELETE FROM e2e_psql")
	if err == nil || !strings.Contains(out, "Pyx") {
		t.Fatalf("psql DELETE without WHERE: %v %q", err, out)
	}
}
