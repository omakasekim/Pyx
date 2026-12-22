package e2e

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
)

// pgx's large-object API (SQL calls to lo_create, lo_open, loread, lowrite,
// lo_lseek64, lo_tell64, lo_truncate64, lo_close, lo_unlink) works through Pyx.
func TestLargeObjectsPgx(t *testing.T) {
	c := connect(t, proxyDSN)
	ctx := ctxT(t)
	tx, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	los := tx.LargeObjects()
	oid, err := los.Create(ctx, 0)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	obj, err := los.Open(ctx, oid, pgx.LargeObjectModeRead|pgx.LargeObjectModeWrite)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	payload := bytes.Repeat([]byte("pyx large object "), 64<<10) // ~1.1 MB
	if n, err := obj.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("write: n=%d err=%v", n, err)
	}
	if pos, err := obj.Tell(); err != nil || pos != int64(len(payload)) {
		t.Fatalf("tell: %d %v", pos, err)
	}
	if _, err := obj.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek: %v", err)
	}
	got, err := io.ReadAll(obj)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("read back %d bytes (want %d), err=%v", len(got), len(payload), err)
	}
	if err := obj.Truncate(10); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if err := obj.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := los.Unlink(ctx, oid); err != nil {
		t.Fatalf("unlink: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

// procOID looks a pg_catalog function up on the server directly.
func procOID(t *testing.T, signature string) uint32 {
	t.Helper()
	d := connect(t, directDSN)
	var oid uint32
	if err := d.QueryRow(ctxT(t), "SELECT $1::regprocedure::oid", signature).Scan(&oid); err != nil {
		t.Fatalf("resolve %s: %v", signature, err)
	}
	return oid
}

func int4(v int32) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(v))
}

// fastpath sends one FunctionCall with binary arguments and result, and
// returns the result and the first error.
func fastpath(t *testing.T, fe *pgproto3.Frontend, oid uint32, args ...[]byte) ([]byte, *pgproto3.ErrorResponse) {
	t.Helper()
	fe.Send(&pgproto3.FunctionCall{Function: oid, ArgFormatCodes: []uint16{1}, Arguments: args, ResultFormatCode: 1})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	var result []byte
	var firstErr *pgproto3.ErrorResponse
	for {
		msg, err := fe.Receive()
		if err != nil {
			t.Fatalf("receive: %v", err)
		}
		switch m := msg.(type) {
		case *pgproto3.FunctionCallResponse:
			result = append([]byte(nil), m.Result...)
		case *pgproto3.ErrorResponse:
			if firstErr == nil {
				cp := *m
				firstErr = &cp
			}
		case *pgproto3.ReadyForQuery:
			return result, firstErr
		}
	}
}

func query(t *testing.T, fe *pgproto3.Frontend, sql string) (string, *pgproto3.ErrorResponse) {
	t.Helper()
	fe.Send(&pgproto3.Query{String: sql})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	return untilReady(t, fe)
}

// The large-object calls libpq makes over FunctionCall (lo_creat, lo_open,
// lowrite, lo_lseek, loread, lo_close, lo_unlink) are allowed.
func TestFunctionCallLargeObjects(t *testing.T) {
	oids := map[string]uint32{}
	for name, sig := range map[string]string{
		"lo_creat":  "lo_creat(integer)",
		"lo_open":   "lo_open(oid, integer)",
		"lowrite":   "lowrite(integer, bytea)",
		"lo_lseek":  "lo_lseek(integer, integer, integer)",
		"loread":    "loread(integer, integer)",
		"lo_close":  "lo_close(integer)",
		"lo_unlink": "lo_unlink(oid)",
	} {
		oids[name] = procOID(t, sig)
	}
	fe, _ := hijack(t)
	call := func(name string, args ...[]byte) []byte {
		t.Helper()
		res, e := fastpath(t, fe, oids[name], args...)
		if e != nil {
			t.Fatalf("%s: %s %s", name, e.Code, e.Message)
		}
		return res
	}
	if got, e := query(t, fe, "BEGIN"); e != nil {
		t.Fatalf("BEGIN: %q %v", got, e)
	}
	loOID := call("lo_creat", int4(-1))
	fd := call("lo_open", loOID, int4(0x60000))
	payload := []byte("written over FunctionCall through Pyx")
	if n := call("lowrite", fd, payload); int32(binary.BigEndian.Uint32(n)) != int32(len(payload)) {
		t.Fatalf("lowrite wrote %v", n)
	}
	call("lo_lseek", fd, int4(0), int4(0))
	if got := call("loread", fd, int4(int32(len(payload)))); !bytes.Equal(got, payload) {
		t.Fatalf("loread = %q", got)
	}
	call("lo_close", fd)
	if got, e := query(t, fe, "COMMIT"); e != nil {
		t.Fatalf("COMMIT: %q %v", got, e)
	}
	call("lo_unlink", loOID)
}

// set_config over FunctionCall would change lock_timeout without Pyx seeing a
// SET. It is refused, and the server's setting is untouched.
func TestFunctionCallSetConfigRefused(t *testing.T) {
	setConfig := procOID(t, "set_config(text, text, boolean)")
	fe, _ := hijack(t)
	if _, e := query(t, fe, "SET lock_timeout = '2s'"); e != nil {
		t.Fatal(e.Message)
	}
	fe.Send(&pgproto3.FunctionCall{
		Function:         setConfig,
		ArgFormatCodes:   []uint16{0},
		Arguments:        [][]byte{[]byte("lock_timeout"), []byte("0"), []byte("false")},
		ResultFormatCode: 0,
	})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	got, e := untilReady(t, fe)
	if e == nil || e.Code != "42501" || !strings.Contains(e.Message, "Pyx") {
		t.Fatalf("set_config FunctionCall: %q %+v, want Pyx 42501", got, e)
	}
	fe.Send(&pgproto3.Query{String: "SHOW lock_timeout"})
	_ = fe.Flush()
	var shown string
	for {
		msg, err := fe.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if dr, ok := msg.(*pgproto3.DataRow); ok {
			shown = string(dr.Values[0])
		}
		if _, ok := msg.(*pgproto3.ReadyForQuery); ok {
			break
		}
	}
	if shown != "2s" {
		t.Fatalf("server lock_timeout = %q after refused set_config, want 2s", shown)
	}
}

func TestFunctionCallUnknownOIDRefused(t *testing.T) {
	fe, _ := hijack(t)
	_, e := fastpath(t, fe, 4000000000, int4(1))
	if e == nil || e.Code != "42501" || !strings.Contains(e.Message, "Pyx") {
		t.Fatalf("unknown OID: %+v, want Pyx 42501", e)
	}
	// The connection is still usable.
	if got, e := query(t, fe, "SELECT 1"); e != nil || got != "TDCZ" {
		t.Fatalf("SELECT 1 after refusal: %q %v", got, e)
	}
}
