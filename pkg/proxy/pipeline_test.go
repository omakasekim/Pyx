package proxy

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/omakasekim/Pyx/pkg/protocol"
)

func readTypes(t *testing.T, r io.Reader, n int) (string, []*protocol.Packet) {
	t.Helper()
	var types []byte
	var pkts []*protocol.Packet
	for i := 0; i < n; i++ {
		p, err := protocol.ReadPacket(r)
		if err != nil {
			t.Fatalf("read %d after %q: %v", i, types, err)
		}
		types = append(types, p.Type)
		pkts = append(pkts, p)
	}
	return string(types), pkts
}

func writeAll(t *testing.T, w io.Writer, pkts ...*protocol.Packet) {
	t.Helper()
	for _, p := range pkts {
		if _, err := p.WriteTo(w); err != nil {
			t.Fatal(err)
		}
	}
}

func execute(name, sql string) []*protocol.Packet {
	return []*protocol.Packet{
		protocol.BuildParsePacket(name, sql),
		protocol.BuildBindPacket(name, name),
		protocol.BuildExecutePacket(name, 0),
	}
}

// Everything up to Sync is one implicit transaction, so ROLLBACK in the
// pipeline undoes the SET before it.
func TestProxyPipelineRollbackUndoesSet(t *testing.T) {
	mb := startMockPostgresBackend(t, 64)
	defer mb.Close()
	srv, stop := startTestProxy(t, Config{TargetAddr: mb.Addr(), StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	pkts := append(execute("a", "SET lock_timeout = '2s'"), execute("b", "ROLLBACK")...)
	writeAll(t, client, append(pkts, protocol.BuildSyncPacket())...)
	if got, _ := readTypes(t, client, 7); got != "12C12CZ" {
		t.Fatalf("pipeline replies %q", got)
	}
	r, _ := sendSimpleQuery(t, client, "ALTER TABLE users ADD COLUMN x int")
	if f, _ := protocol.ParseErrorResponse(r); r.Type != protocol.BackendErrorResponse || f.Code != "55P03" {
		t.Fatalf("ALTER after rolled-back pipeline SET: %q %+v", r.Type, f)
	}

	// COMMIT keeps it.
	pkts = append(execute("c", "SET lock_timeout = '2s'"), execute("d", "COMMIT")...)
	writeAll(t, client, append(pkts, protocol.BuildSyncPacket())...)
	readTypes(t, client, 7)
	if r, _ := sendSimpleQuery(t, client, "ALTER TABLE users ADD COLUMN x int"); r.Type != protocol.BackendCommandComplete {
		t.Fatalf("ALTER after committed pipeline SET: %q", r.Type)
	}
}

// A portal bound while lock_timeout was set must be checked again when a
// statement executed after the Bind turned the timeout off.
func TestProxyExecuteRechecksAfterStateChange(t *testing.T) {
	mb := startMockPostgresBackend(t, 64)
	defer mb.Close()
	srv, stop := startTestProxy(t, Config{TargetAddr: mb.Addr(), StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	sendSimpleQuery(t, client, "SET lock_timeout = '2s'")
	writeAll(t, client,
		protocol.BuildParsePacket("ddl", "ALTER TABLE users ADD COLUMN y int"),
		protocol.BuildBindPacket("ddl", "ddl"),
		protocol.BuildParsePacket("off", "SET lock_timeout = 0"),
		protocol.BuildBindPacket("off", "off"),
		protocol.BuildExecutePacket("off", 0),
		protocol.BuildExecutePacket("ddl", 0),
		protocol.BuildSyncPacket(),
	)
	got, pkts := readTypes(t, client, 7)
	if got != "1212CEZ" {
		t.Fatalf("replies %q, want 1212CEZ", got)
	}
	if f, _ := protocol.ParseErrorResponse(pkts[5]); f.Code != "55P03" {
		t.Fatalf("refusal %+v", f)
	}
	drain := time.After(300 * time.Millisecond)
	for {
		select {
		case q := <-mb.received:
			if strings.HasPrefix(q, "EXEC:ddl:") {
				t.Fatalf("backend executed %q", q)
			}
			continue
		case <-drain:
		}
		break
	}
}

// A refused query sent while an earlier one is still running is answered
// after it, not ahead of it.
func TestProxyRefusalKeepsResponseOrder(t *testing.T) {
	addr := scriptedBackend(t, func(c net.Conn, r *bufio.Reader) {
		if writeAuthOkReady(c) != nil {
			return
		}
		for {
			pkt, err := protocol.ReadPacket(r)
			if err != nil {
				return
			}
			switch pkt.Type {
			case protocol.MsgQuery:
				q, _ := pkt.ExtractQuery()
				if strings.Contains(q, "slow") {
					time.Sleep(200 * time.Millisecond)
				}
				_, _ = protocol.BuildCommandComplete("SELECT 1").WriteTo(c)
				_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
			case protocol.MsgSync:
				_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
			}
		}
	})
	srv, stop := startTestProxy(t, Config{TargetAddr: addr, StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	writeAll(t, client,
		protocol.BuildQueryPacket("SELECT 'slow'"),
		protocol.BuildQueryPacket("DROP TABLE users"),
		protocol.BuildQueryPacket("SELECT 2"),
	)
	if got, _ := readTypes(t, client, 6); got != "CZEZCZ" {
		t.Fatalf("replies %q, want CZEZCZ", got)
	}

	// The same for a refused extended statement queued behind a slow query.
	writeAll(t, client, protocol.BuildQueryPacket("SELECT 'slow'"))
	writeAll(t, client, append(execute("x", "TRUNCATE users"), protocol.BuildSyncPacket())...)
	if got, _ := readTypes(t, client, 4); got != "CZEZ" {
		t.Fatalf("extended replies %q, want CZEZ", got)
	}
}

// A CopyData message over the 64 MB buffered limit is streamed to the backend
// after login, without Pyx holding the whole message.
func TestProxyStreamsLargeClientCopyData(t *testing.T) {
	const body = 80 << 20
	got := make(chan int64, 1)
	addr := scriptedBackend(t, func(c net.Conn, r *bufio.Reader) {
		if writeAuthOkReady(c) != nil {
			return
		}
		if _, err := protocol.ReadPacket(r); err != nil { // COPY ... FROM STDIN
			return
		}
		_, _ = (&protocol.Packet{Type: 'G', Payload: []byte{0, 0, 1, 0, 0}}).WriteTo(c)
		var total int64
		for {
			typ, n, err := protocol.ReadHeader(r)
			if err != nil {
				return
			}
			if typ == 'c' {
				break
			}
			m, _ := io.CopyN(io.Discard, r, int64(n))
			total += m
		}
		got <- total
		_, _ = protocol.BuildCommandComplete("COPY 1").WriteTo(c)
		_, _ = protocol.BuildReadyForQuery(protocol.TxIdle).WriteTo(c)
	})
	srv, stop := startTestProxy(t, Config{TargetAddr: addr, StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(60 * time.Second))

	writeAll(t, client, protocol.BuildQueryPacket("COPY blobs FROM STDIN"))
	if p, err := protocol.ReadPacket(client); err != nil || p.Type != 'G' {
		t.Fatalf("want CopyInResponse: %v %+v", err, p)
	}
	chunk := make([]byte, 1<<20)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var hdr [5]byte
	hdr[0] = 'd'
	binary.BigEndian.PutUint32(hdr[1:], body+4)
	if _, err := client.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	for sent := 0; sent < body; sent += len(chunk) {
		if _, err := client.Write(chunk); err != nil {
			t.Fatalf("write CopyData after %d MB: %v", sent>>20, err)
		}
	}
	writeAll(t, client, &protocol.Packet{Type: 'c'})
	if types, _ := readTypes(t, client, 2); types != "CZ" {
		t.Fatalf("after CopyDone: %q", types)
	}
	if n := <-got; n != body {
		t.Fatalf("backend received %d bytes, want %d", n, body)
	}
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("relaying one %d MB CopyData allocated %d KiB", body>>20, alloc>>10)
	if alloc > 16<<20 {
		t.Fatalf("relaying an %d MB CopyData allocated %d MB", body>>20, alloc>>20)
	}
}
