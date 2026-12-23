package proxy

import (
	"bufio"
	"io"
	"net"
	"testing"
	"time"

	"github.com/omakasekim/Pyx/pkg/protocol"
)

// extendedCopyBackend behaves as PostgreSQL does for COPY FROM STDIN over the
// extended protocol: Sync and Flush are ignored while COPY data is read.
func extendedCopyBackend(c net.Conn, r *bufio.Reader) {
	if writeAuthOkReady(c) != nil {
		return
	}
	copying, isCopy := false, map[string]bool{}
	for {
		p, err := protocol.ReadPacket(r)
		if err != nil {
			return
		}
		var out []*protocol.Packet
		switch p.Type {
		case protocol.MsgQuery:
			out = append(out, protocol.BuildCommandComplete("OK"), protocol.BuildReadyForQuery(protocol.TxIdle))
		case protocol.MsgParse:
			name, q, _, _ := p.ExtractParse()
			isCopy[name] = len(q) > 4 && q[:4] == "COPY"
			out = append(out, protocol.BuildParseComplete())
		case protocol.MsgBind:
			out = append(out, protocol.BuildBindComplete())
		case protocol.MsgExecute:
			name, _, _ := p.ExtractExecute()
			if isCopy[name] {
				copying = true
				out = append(out, &protocol.Packet{Type: 'G', Length: 7, Payload: []byte{0, 0, 0}})
			} else {
				out = append(out, protocol.BuildCommandComplete("OK"))
			}
		case 'c':
			if copying {
				copying = false
				out = append(out, protocol.BuildCommandComplete("COPY 1"))
			}
		case protocol.MsgSync:
			if !copying {
				out = append(out, protocol.BuildReadyForQuery(protocol.TxIdle))
			}
		}
		for _, o := range out {
			if _, err := o.WriteTo(c); err != nil {
				return
			}
		}
	}
}

// libpq sends Sync right behind an extended-protocol COPY and again after
// CopyDone, and gets one ReadyForQuery. Pyx expected two, so every refusal
// after such a COPY was answered one message late: a refused DROP TABLE looked
// like an empty success.
func TestExtendedCopyDoesNotShiftLaterRefusals(t *testing.T) {
	for _, late := range []bool{false, true} { // first Sync sent before or after CopyInResponse arrives
		srv, stop := startTestProxy(t, Config{TargetAddr: scriptedBackend(t, extendedCopyBackend), StrictMode: true})
		t.Cleanup(stop)
		client := dialAndHandshake(t, srv.Addr().String(), nil)
		t.Cleanup(func() { _ = client.Close() })
		_ = client.SetDeadline(time.Now().Add(10 * time.Second))
		for round := 0; round < 3; round++ {
			pkts := execute("c", "COPY t FROM STDIN")
			if !late {
				pkts = append(pkts, protocol.BuildSyncPacket())
			}
			writeAll(t, client, pkts...)
			if got, _ := readTypes(t, client, 3); got != "12G" {
				t.Fatalf("COPY start: %q", got)
			}
			if late {
				writeAll(t, client, protocol.BuildSyncPacket())
			}
			writeAll(t, client,
				&protocol.Packet{Type: protocol.MsgCopyData, Payload: []byte("1\n")},
				&protocol.Packet{Type: 'c'}, protocol.BuildSyncPacket())
			if got, _ := readTypes(t, client, 2); got != "CZ" {
				t.Fatalf("COPY end: %q", got)
			}
			writeAll(t, client, protocol.BuildQueryPacket("DROP TABLE t"))
			if got, _ := readTypes(t, client, 2); got != "EZ" {
				t.Fatalf("late=%v round %d: refused DROP TABLE answered %q, want EZ", late, round, got)
			}
			writeAll(t, client, protocol.BuildQueryPacket("SELECT 1"))
			if got, _ := readTypes(t, client, 2); got != "CZ" {
				t.Fatalf("late=%v round %d: SELECT answered %q", late, round, got)
			}
		}
	}
}

// A lock_timeout given at connection time is what the server uses.
func TestStartupLockTimeoutIsKnown(t *testing.T) {
	mb := startMockPostgresBackend(t, 16)
	defer mb.Close()
	srv, stop := startTestProxy(t, Config{TargetAddr: mb.Addr(), StrictMode: true})
	defer stop()
	client := dialAndHandshake(t, srv.Addr().String(), map[string]string{"user": "u", "lock_timeout": "2s"})
	defer client.Close()
	if r, _ := sendSimpleQuery(t, client, "ALTER TABLE users ADD COLUMN x int"); r.Type != protocol.BackendCommandComplete {
		t.Fatalf("ALTER with a startup lock_timeout: %q", r.Type)
	}
}

// A connection that sends nothing must not hold a PostgreSQL connection.
func TestSilentClientOpensNoBackendConnection(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dialled := make(chan struct{}, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			defer c.Close()
			dialled <- struct{}{}
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	srv, stop := startTestProxy(t, Config{TargetAddr: l.Addr().String(), StrictMode: true})
	defer stop()
	client, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case <-dialled:
		t.Fatal("Pyx dialled the backend for a client that sent nothing")
	case <-time.After(300 * time.Millisecond):
	}
}
