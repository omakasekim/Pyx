package proxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/omakasekim/Pyx/pkg/protocol"
)

// scriptedBackend accepts one connection after another and hands each to fn
// once the startup packet has been read.
func scriptedBackend(t *testing.T, fn func(c net.Conn, r *bufio.Reader)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = l.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				r := bufio.NewReader(c)
				if _, err := protocol.ReadStartupPacket(r); err != nil {
					return
				}
				fn(c, r)
			}()
		}
	}()
	return l.Addr().String()
}

func writeAuthOkReady(c net.Conn) error {
	authOk := &protocol.Packet{Type: protocol.BackendAuthentication, Payload: []byte{0, 0, 0, 0}}
	if _, err := authOk.WriteTo(c); err != nil {
		return err
	}
	_, err := protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
	return err
}

func readUntilReady(t *testing.T, r io.Reader) []*protocol.Packet {
	t.Helper()
	var out []*protocol.Packet
	for {
		p, err := protocol.ReadPacket(r)
		if err != nil {
			t.Fatalf("read: %v (after %d packets)", err, len(out))
		}
		out = append(out, p)
		if p.Type == protocol.BackendReadyForQuery {
			return out
		}
	}
}

// Allowed COPY FROM STDIN and COPY TO STDOUT run their CopyIn/CopyOut
// sub-protocol through the proxy unchanged; COPY ... PROGRAM is refused.
func TestProxyCopySubProtocol(t *testing.T) {
	gotRows := make(chan string, 1)
	addr := scriptedBackend(t, func(c net.Conn, r *bufio.Reader) {
		if writeAuthOkReady(c) != nil {
			return
		}
		for {
			pkt, err := protocol.ReadPacket(r)
			if err != nil || pkt.Type == protocol.MsgTerminate {
				return
			}
			if pkt.Type != protocol.MsgQuery {
				continue
			}
			q, _ := pkt.ExtractQuery()
			switch {
			case strings.Contains(q, "FROM STDIN"):
				// CopyInResponse: text format, 1 column.
				_, _ = (&protocol.Packet{Type: 'G', Payload: []byte{0, 0, 1, 0, 0}}).WriteTo(c)
				var rows bytes.Buffer
				for {
					d, err := protocol.ReadPacket(r)
					if err != nil {
						return
					}
					if d.Type == 'd' {
						rows.Write(d.Payload)
						continue
					}
					if d.Type == 'c' {
						break
					}
				}
				gotRows <- rows.String()
				_, _ = protocol.BuildCommandComplete("COPY 2").WriteTo(c)
			case strings.Contains(q, "TO STDOUT"):
				_, _ = (&protocol.Packet{Type: 'H', Payload: []byte{0, 0, 1, 0, 0}}).WriteTo(c)
				_, _ = (&protocol.Packet{Type: 'd', Payload: []byte("1\talice\n")}).WriteTo(c)
				_, _ = (&protocol.Packet{Type: 'd', Payload: []byte("2\tbob\n")}).WriteTo(c)
				_, _ = (&protocol.Packet{Type: 'c'}).WriteTo(c)
				_, _ = protocol.BuildCommandComplete("COPY 2").WriteTo(c)
			default:
				_, _ = protocol.BuildCommandComplete("OK").WriteTo(c)
			}
			_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
		}
	})
	srv, stop := startTestProxy(t, Config{TargetAddr: addr, StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	// COPY FROM STDIN
	if _, err := protocol.BuildQueryPacket("COPY users (id, name) FROM STDIN").WriteTo(client); err != nil {
		t.Fatal(err)
	}
	g, err := protocol.ReadPacket(client)
	if err != nil || g.Type != 'G' {
		t.Fatalf("want CopyInResponse, got %v %+v", err, g)
	}
	for _, row := range []string{"1\talice\n", "2\tbob\n"} {
		_, _ = (&protocol.Packet{Type: 'd', Payload: []byte(row)}).WriteTo(client)
	}
	_, _ = (&protocol.Packet{Type: 'c'}).WriteTo(client)
	resp := readUntilReady(t, client)
	if resp[0].Type != protocol.BackendCommandComplete {
		t.Fatalf("COPY FROM STDIN: got %q", resp[0].Type)
	}
	if rows := <-gotRows; rows != "1\talice\n2\tbob\n" {
		t.Fatalf("backend got rows %q", rows)
	}

	// COPY TO STDOUT
	if _, err := protocol.BuildQueryPacket("COPY users TO STDOUT").WriteTo(client); err != nil {
		t.Fatal(err)
	}
	resp = readUntilReady(t, client)
	var types []byte
	for _, p := range resp {
		types = append(types, p.Type)
	}
	if string(types) != "HddcCZ" {
		t.Fatalf("COPY TO STDOUT packet types %q, want HddcCZ", types)
	}

	// COPY ... PROGRAM never reaches the backend.
	r, _ := sendSimpleQuery(t, client, "COPY users TO PROGRAM 'nc evil 9'")
	if r.Type != protocol.BackendErrorResponse {
		t.Fatalf("COPY PROGRAM: got %q, want ErrorResponse", r.Type)
	}
	fields, _ := protocol.ParseErrorResponse(r)
	if fields.Code != "42501" {
		t.Fatalf("COPY PROGRAM SQLSTATE %q", fields.Code)
	}
	if r, _ := sendSimpleQuery(t, client, "SELECT 1"); r.Type != protocol.BackendCommandComplete {
		t.Fatalf("connection unusable after blocked COPY: %q", r.Type)
	}
}

// A result row larger than the 64 MB client-message cap is relayed without
// dropping the connection, and without buffering the whole row in Pyx.
func TestProxyRelaysLargeBackendRow(t *testing.T) {
	const rowBody = 80 << 20
	addr := scriptedBackend(t, func(c net.Conn, r *bufio.Reader) {
		if writeAuthOkReady(c) != nil {
			return
		}
		for {
			pkt, err := protocol.ReadPacket(r)
			if err != nil || pkt.Type != protocol.MsgQuery {
				return
			}
			var hdr [5]byte
			hdr[0] = protocol.BackendDataRow
			binary.BigEndian.PutUint32(hdr[1:], rowBody+4)
			if _, err := c.Write(hdr[:]); err != nil {
				return
			}
			chunk := make([]byte, 1<<20)
			for sent := 0; sent < rowBody; sent += len(chunk) {
				if _, err := c.Write(chunk); err != nil {
					return
				}
			}
			_, _ = protocol.BuildCommandComplete("SELECT 1").WriteTo(c)
			_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
		}
	})
	srv, stop := startTestProxy(t, Config{TargetAddr: addr, StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(60 * time.Second))

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	if _, err := protocol.BuildQueryPacket("SELECT big FROM blobs").WriteTo(client); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(client)
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatalf("read DataRow header: %v", err)
	}
	if hdr[0] != protocol.BackendDataRow || binary.BigEndian.Uint32(hdr[1:]) != rowBody+4 {
		t.Fatalf("header %q len %d", hdr[0], binary.BigEndian.Uint32(hdr[1:]))
	}
	if n, err := io.CopyN(io.Discard, br, rowBody); err != nil {
		t.Fatalf("row body: read %d: %v", n, err)
	}
	resp := readUntilReady(t, br)
	if resp[0].Type != protocol.BackendCommandComplete {
		t.Fatalf("after row: %q", resp[0].Type)
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 16<<20 {
		t.Fatalf("relaying an %d MB row allocated %d MB", rowBody>>20, got>>20)
	}
}

func TestProxyBackendMessageCap(t *testing.T) {
	addr := scriptedBackend(t, func(c net.Conn, r *bufio.Reader) {
		if writeAuthOkReady(c) != nil {
			return
		}
		if _, err := protocol.ReadPacket(r); err != nil {
			return
		}
		var hdr [5]byte
		hdr[0] = protocol.BackendDataRow
		binary.BigEndian.PutUint32(hdr[1:], 2<<20+4)
		_, _ = c.Write(hdr[:])
		_, _ = c.Write(make([]byte, 2<<20))
	})
	srv, stop := startTestProxy(t, Config{TargetAddr: addr, StrictMode: true, MaxBackendMessage: 1 << 20})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = protocol.BuildQueryPacket("SELECT big").WriteTo(client)
	if p, err := protocol.ReadPacket(client); err == nil {
		t.Fatalf("message over --max-backend-message relayed: %q len %d", p.Type, len(p.Payload))
	}
}

// Before AuthenticationOk only small authentication messages are accepted;
// afterwards a large query goes through.
func TestProxyPreAuthMessageCap(t *testing.T) {
	gotPassword := make(chan int, 4)
	addr := scriptedBackend(t, func(c net.Conn, r *bufio.Reader) {
		// AuthenticationCleartextPassword
		if _, err := (&protocol.Packet{Type: protocol.BackendAuthentication, Payload: []byte{0, 0, 0, 3}}).WriteTo(c); err != nil {
			return
		}
		p, err := protocol.ReadPacket(r)
		if err != nil {
			return
		}
		gotPassword <- len(p.Payload)
		if writeAuthOkReady(c) != nil {
			return
		}
		for {
			q, err := protocol.ReadPacket(r)
			if err != nil {
				return
			}
			if q.Type == protocol.MsgQuery {
				_, _ = protocol.BuildCommandComplete("SELECT 1").WriteTo(c)
				_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
			}
		}
	})
	srv, stop := startTestProxy(t, Config{TargetAddr: addr, StrictMode: true})
	defer stop()

	login := func(passwordLen int) (net.Conn, *protocol.Packet, error) {
		c, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = protocol.BuildStartupPacket(map[string]string{"user": "u"}).WriteTo(c)
		if p, err := protocol.ReadPacket(c); err != nil || p.Type != protocol.BackendAuthentication {
			t.Fatalf("want auth request, got %v %+v", err, p)
		}
		pw := append(bytes.Repeat([]byte("x"), passwordLen), 0)
		_, _ = (&protocol.Packet{Type: protocol.MsgPassword, Payload: pw}).WriteTo(c)
		p, err := protocol.ReadPacket(c)
		return c, p, err
	}

	c, p, err := login(200 << 10)
	c.Close()
	if err == nil && p.Type != protocol.BackendErrorResponse {
		t.Fatalf("oversized pre-auth message: got %q, want ErrorResponse or close", p.Type)
	}
	select {
	case n := <-gotPassword:
		t.Fatalf("backend received a %d-byte pre-auth message", n)
	case <-time.After(200 * time.Millisecond):
	}

	c, p, err = login(16)
	defer c.Close()
	if err != nil || p.Type != protocol.BackendAuthentication {
		t.Fatalf("normal login: %v %+v", err, p)
	}
	readUntilReady(t, c)
	<-gotPassword
	big := "SELECT '" + strings.Repeat("y", 1<<20) + "'"
	if r, _ := sendSimpleQuery(t, c, big); r.Type != protocol.BackendCommandComplete {
		t.Fatalf("1 MB query after login: got %q", r.Type)
	}
}

// ROLLBACK inside a multi-statement query with no BEGIN rolls back the
// implicit block, so the SET before it does not protect the next message.
func TestProxyImplicitBlockRollbackAcrossMessages(t *testing.T) {
	mb := startMockPostgresBackend(t, 16)
	defer mb.Close()
	srv, stop := startTestProxy(t, Config{TargetAddr: mb.Addr(), StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()

	if r, _ := sendSimpleQuery(t, client, "SET lock_timeout = '2s'; ROLLBACK"); r.Type == protocol.BackendErrorResponse {
		t.Fatalf("SET; ROLLBACK refused")
	}
	r, _ := sendSimpleQuery(t, client, "ALTER TABLE users ADD COLUMN x int")
	if r.Type != protocol.BackendErrorResponse {
		t.Fatalf("ALTER after rolled-back SET: got %q, want ErrorResponse", r.Type)
	}
	fields, _ := protocol.ParseErrorResponse(r)
	if !strings.Contains(fields.Message, "lock_timeout") {
		t.Fatalf("unexpected rejection %+v", fields)
	}
}
