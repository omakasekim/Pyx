package proxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omakasekim/Pyx/pkg/gatekeeper"
	"github.com/omakasekim/Pyx/pkg/protocol"
)

// Catalog OIDs the mock reports. They only have to be consistent within a test.
const (
	oidLoOpen    = 952
	oidLoread    = 954
	oidSetConfig = 2078
	oidMyFunc    = 41000
)

type mockFunc struct {
	oid    uint32
	schema string
	name   string
}

// fcMock is a backend that answers the Pyx catalog lookup and FunctionCall.
type fcMock struct {
	l           net.Listener
	funcs       []mockFunc
	failLookups atomic.Int32 // answer this many lookups with an error first
	lookups     atomic.Int32
	lookupSQL   atomic.Value
	calls       chan uint32
	queries     chan string
	wg          sync.WaitGroup
}

func startFCMock(t *testing.T, funcs []mockFunc) *fcMock {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &fcMock{l: l, funcs: funcs, calls: make(chan uint32, 16), queries: make(chan string, 16)}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				defer c.Close()
				m.serve(c)
			}()
		}
	}()
	t.Cleanup(func() { _ = l.Close(); m.wg.Wait() })
	return m
}

func dataRow(cols ...string) *protocol.Packet {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, int16(len(cols)))
	for _, c := range cols {
		_ = binary.Write(&b, binary.BigEndian, int32(len(c)))
		b.WriteString(c)
	}
	return &protocol.Packet{Type: protocol.BackendDataRow, Payload: b.Bytes()}
}

func (m *fcMock) serve(c net.Conn) {
	r := bufio.NewReader(c)
	if _, err := protocol.ReadStartupPacket(r); err != nil {
		return
	}
	var authOk [9]byte
	authOk[0] = protocol.BackendAuthentication
	binary.BigEndian.PutUint32(authOk[1:5], 8)
	_, _ = c.Write(authOk[:])
	_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
	for {
		pkt, err := protocol.ReadPacket(r)
		if err != nil {
			return
		}
		switch pkt.Type {
		case protocol.MsgQuery:
			sql, _ := pkt.ExtractQuery()
			if strings.Contains(sql, "pg_proc") {
				m.lookups.Add(1)
				m.lookupSQL.Store(sql)
				if m.failLookups.Load() > 0 {
					m.failLookups.Add(-1)
					_, _ = protocol.BuildErrorResponse("ERROR", "25P02", "current transaction is aborted", "").WriteTo(c)
					_, _ = protocol.BuildReadyForQuery(protocol.TxFailed).WriteTo(c)
					continue
				}
				_, _ = (&protocol.Packet{Type: protocol.BackendRowDescription, Payload: []byte{0, 0}}).WriteTo(c)
				for _, f := range m.funcs {
					_, _ = dataRow(strconv.FormatUint(uint64(f.oid), 10), f.schema, f.name).WriteTo(c)
				}
				_, _ = protocol.BuildCommandComplete("SELECT " + strconv.Itoa(len(m.funcs))).WriteTo(c)
				_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
				continue
			}
			m.queries <- sql
			_, _ = protocol.BuildCommandComplete("SELECT 1").WriteTo(c)
			_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
		case 'F':
			if len(pkt.Payload) < 4 {
				return
			}
			oid := binary.BigEndian.Uint32(pkt.Payload[:4])
			m.calls <- oid
			// FunctionCallResponse with a 4-byte result.
			_, _ = (&protocol.Packet{Type: 'V', Payload: []byte{0, 0, 0, 4, 0, 0, 0, 7}}).WriteTo(c)
			_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
		case protocol.MsgSync:
			_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
		case protocol.MsgTerminate:
			return
		}
	}
}

func catalogFuncs() []mockFunc {
	return []mockFunc{
		{oidLoOpen, "pg_catalog", "lo_open"},
		{oidLoread, "pg_catalog", "loread"},
	}
}

// functionCall builds a FunctionCall message with int4 text-format arguments.
func functionCall(oid uint32, args ...int32) *protocol.Packet {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, oid)
	_ = binary.Write(&b, binary.BigEndian, int16(1))
	_ = binary.Write(&b, binary.BigEndian, int16(1)) // binary arguments
	_ = binary.Write(&b, binary.BigEndian, int16(len(args)))
	for _, a := range args {
		_ = binary.Write(&b, binary.BigEndian, int32(4))
		_ = binary.Write(&b, binary.BigEndian, a)
	}
	_ = binary.Write(&b, binary.BigEndian, int16(1))
	return &protocol.Packet{Type: 'F', Payload: b.Bytes()}
}

// callAndRead sends pkt and returns the message types up to ReadyForQuery and
// the first ErrorResponse.
func callAndRead(t *testing.T, client net.Conn, pkt *protocol.Packet) (string, *protocol.ErrorFields) {
	t.Helper()
	if _, err := pkt.WriteTo(client); err != nil {
		t.Fatal(err)
	}
	return fcReadUntilReady(t, client)
}

func fcReadUntilReady(t *testing.T, client net.Conn) (string, *protocol.ErrorFields) {
	t.Helper()
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = client.SetReadDeadline(time.Time{}) }()
	var types string
	var firstErr *protocol.ErrorFields
	for {
		p, err := protocol.ReadPacket(client)
		if err != nil {
			t.Fatalf("read after %q: %v", types, err)
		}
		types += string(p.Type)
		if p.Type == protocol.BackendErrorResponse && firstErr == nil {
			f, _ := protocol.ParseErrorResponse(p)
			firstErr = &f
		}
		if p.Type == protocol.BackendReadyForQuery {
			return types, firstErr
		}
	}
}

func expectNoCall(t *testing.T, m *fcMock) {
	t.Helper()
	select {
	case oid := <-m.calls:
		t.Fatalf("backend received FunctionCall for OID %d", oid)
	case <-time.After(80 * time.Millisecond):
	}
}

func expectCall(t *testing.T, m *fcMock, want uint32) {
	t.Helper()
	select {
	case oid := <-m.calls:
		if oid != want {
			t.Fatalf("backend got FunctionCall OID %d, want %d", oid, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("backend never received FunctionCall OID %d", want)
	}
}

func expectRefused(t *testing.T, types string, e *protocol.ErrorFields) {
	t.Helper()
	if types != "EZ" || e == nil || e.Code != "42501" || !strings.Contains(e.Message, "Pyx") {
		t.Fatalf("want Pyx 42501 refusal, got %q %+v", types, e)
	}
}

func TestFunctionCallAllowlist(t *testing.T) {
	for _, strict := range []bool{true, false} {
		t.Run("strict="+strconv.FormatBool(strict), func(t *testing.T) {
			m := startFCMock(t, append(catalogFuncs(), mockFunc{oidSetConfig, "pg_catalog", "set_config"}))
			var audit bytes.Buffer
			var auditMu sync.Mutex
			srv, stop := startTestProxy(t, Config{TargetAddr: m.l.Addr().String(), StrictMode: strict, AuditWriter: &lockedWriter{w: &audit, mu: &auditMu}})
			defer stop()
			client := dialAndHandshake(t, srv.Addr().String(), nil)
			defer client.Close()

			// A large-object function goes through and its answer comes back.
			if got, e := callAndRead(t, client, functionCall(oidLoOpen, 1234, 0x40000)); got != "VZ" {
				t.Fatalf("lo_open: %q %+v", got, e)
			}
			expectCall(t, m, oidLoOpen)

			// set_config is refused although the lookup returned it, in every mode.
			got, e := callAndRead(t, client, functionCall(oidSetConfig))
			expectRefused(t, got, e)
			expectNoCall(t, m)

			// An OID the lookup did not return is refused.
			got, e = callAndRead(t, client, functionCall(99999))
			expectRefused(t, got, e)
			expectNoCall(t, m)

			// A FunctionCall too short to hold an OID is refused, not forwarded.
			got, e = callAndRead(t, client, &protocol.Packet{Type: 'F', Payload: []byte{0, 1}})
			expectRefused(t, got, e)
			expectNoCall(t, m)

			// The connection keeps working, and the catalog was read only once.
			if got, _ := callAndRead(t, client, functionCall(oidLoread, 0, 10)); got != "VZ" {
				t.Fatalf("loread: %q", got)
			}
			expectCall(t, m, oidLoread)
			if n := m.lookups.Load(); n != 1 {
				t.Fatalf("catalog looked up %d times, want 1", n)
			}
			if sql, _ := m.lookupSQL.Load().(string); !strings.Contains(sql, "'lo_truncate64'") || !strings.Contains(sql, "pg_catalog") {
				t.Fatalf("lookup does not cover the large-object functions: %s", sql)
			}

			met := srv.GetMetrics()
			if met.BlockedQueries != 3 || met.HazardsByType[gatekeeper.HazardFunctionCallDenied] != 3 {
				t.Fatalf("metrics: blocked=%d byType=%v", met.BlockedQueries, met.HazardsByType)
			}
			auditMu.Lock()
			defer auditMu.Unlock()
			var blocks, allows int
			for _, line := range strings.Split(strings.TrimSpace(audit.String()), "\n") {
				var ev AuditEvent
				if err := json.Unmarshal([]byte(line), &ev); err != nil {
					t.Fatalf("audit line %q: %v", line, err)
				}
				if ev.ProtocolMsg != "FunctionCall" {
					t.Fatalf("audit event %+v", ev)
				}
				switch ev.Decision {
				case "BLOCK":
					blocks++
				case "ALLOW":
					allows++
				}
			}
			if blocks != 3 || allows != 2 {
				t.Fatalf("audit: %d BLOCK, %d ALLOW:\n%s", blocks, allows, audit.String())
			}
		})
	}
}

type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestFunctionCallPolicyAllowsExtraFunctions(t *testing.T) {
	m := startFCMock(t, append(catalogFuncs(), mockFunc{oidMyFunc, "app", "my_func"}))
	pol := gatekeeper.DefaultPolicy(true)
	pol.AllowFunctionCalls = []string{"app.my_func"}
	srv, stop := startTestProxy(t, Config{TargetAddr: m.l.Addr().String(), Policy: &pol})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()

	if got, e := callAndRead(t, client, functionCall(oidMyFunc)); got != "VZ" {
		t.Fatalf("allowed extra function: %q %+v", got, e)
	}
	expectCall(t, m, oidMyFunc)
	sql, _ := m.lookupSQL.Load().(string)
	if !strings.Contains(sql, "'my_func'") {
		t.Fatalf("lookup does not ask for app.my_func: %s", sql)
	}
}

// The resolved name must match the allowlist, not merely appear in the lookup:
// a function of the same name in another schema stays refused.
func TestFunctionCallSchemaMustMatch(t *testing.T) {
	m := startFCMock(t, append(catalogFuncs(), mockFunc{oidMyFunc, "public", "lo_open"}))
	srv, stop := startTestProxy(t, Config{TargetAddr: m.l.Addr().String(), StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()
	got, e := callAndRead(t, client, functionCall(oidMyFunc))
	expectRefused(t, got, e)
	expectNoCall(t, m)
}

// When the lookup fails (in an aborted transaction, say) the call is refused
// and the next FunctionCall looks the catalog up again.
func TestFunctionCallLookupFailureFailsClosed(t *testing.T) {
	m := startFCMock(t, catalogFuncs())
	m.failLookups.Store(1)
	srv, stop := startTestProxy(t, Config{TargetAddr: m.l.Addr().String(), StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()

	got, e := callAndRead(t, client, functionCall(oidLoOpen))
	expectRefused(t, got, e)
	expectNoCall(t, m)
	if got, e := callAndRead(t, client, functionCall(oidLoOpen)); got != "VZ" {
		t.Fatalf("after a failed lookup: %q %+v", got, e)
	}
	expectCall(t, m, oidLoOpen)
	if n := m.lookups.Load(); n != 2 {
		t.Fatalf("lookups = %d, want 2", n)
	}
}

// A FunctionCall sent right behind a simple query is answered after it, and
// the lookup's own messages never reach the client.
func TestFunctionCallPipelinedBehindQuery(t *testing.T) {
	m := startFCMock(t, catalogFuncs())
	srv, stop := startTestProxy(t, Config{TargetAddr: m.l.Addr().String(), StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()

	var buf bytes.Buffer
	_, _ = protocol.BuildQueryPacket("SELECT 1").WriteTo(&buf)
	_, _ = functionCall(oidLoOpen).WriteTo(&buf)
	_, _ = functionCall(oidSetConfig).WriteTo(&buf)
	_, _ = protocol.BuildQueryPacket("SELECT 2").WriteTo(&buf)
	if _, err := client.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"CZ", "VZ", "EZ", "CZ"} {
		if got, _ := fcReadUntilReady(t, client); got != want {
			t.Fatalf("response %d: %q, want %q", i, got, want)
		}
	}
	expectCall(t, m, oidLoOpen)
	expectNoCall(t, m)
}
