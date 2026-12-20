package proxy

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omakasekim/Pyx/pkg/protocol"
)

func startProxyForAuthTest(t *testing.T, targetAddr string) (*Server, context.CancelFunc) {
	t.Helper()
	srv := NewServer(Config{
		ListenAddr: "127.0.0.1:0",
		TargetAddr: targetAddr,
		StrictMode: true,
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_ = srv.Start(ctx)
	}()
	select {
	case <-srv.Ready():
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("proxy did not become ready in time")
	}
	return srv, cancel
}

func TestAuthContract_RejectsAmbiguousStartupBeforeBackend(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var backendReceivedBytes atomic.Int64
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				n, _ := conn.Read(buf)
				if n > 0 {
					backendReceivedBytes.Add(int64(n))
				}
			}(c)
		}
	}()

	srv, cancel := startProxyForAuthTest(t, ln.Addr().String())
	defer cancel()

	cases := []struct {
		name string
		pkt  *protocol.Packet
	}{
		{
			name: "duplicate user",
			pkt: protocol.BuildRawStartupPacket([][2]string{
				{"user", "alice"},
				{"user", "postgres"},
			}, nil),
		},
		{
			name: "oversized user",
			pkt: protocol.BuildRawStartupPacket([][2]string{
				{"user", strings.Repeat("a", protocol.PostgresMaxIdentifierLen+1)},
			}, nil),
		},
		{
			name: "empty user",
			pkt: protocol.BuildRawStartupPacket([][2]string{
				{"user", ""},
			}, nil),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, dialErr := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
			if dialErr != nil {
				t.Fatal(dialErr)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

			if _, err := tc.pkt.WriteTo(conn); err != nil {
				t.Fatal(err)
			}
			resp, err := protocol.ReadPacket(conn)
			if err != nil {
				t.Fatalf("expected FATAL ErrorResponse, got read error: %v", err)
			}
			if resp.Type != protocol.BackendErrorResponse {
				t.Fatalf("expected ErrorResponse 'E', got 0x%02x", resp.Type)
			}
			fields, err := protocol.ParseErrorResponse(resp)
			if err != nil {
				t.Fatalf("ParseErrorResponse failed: %v", err)
			}
			if fields.Code != "08P01" {
				t.Fatalf("expected SQLSTATE 08P01, got %q (%s)", fields.Code, fields.Message)
			}
		})
	}

	time.Sleep(100 * time.Millisecond)
	if got := backendReceivedBytes.Load(); got != 0 {
		t.Fatalf("backend should receive 0 bytes for rejected startup packets, got %d", got)
	}
}

func TestAuthContract_BlocksEverythingButAuthBeforeAuthenticationOk(t *testing.T) {
	// 'F' is FunctionCall, which runs a function without a query.
	for _, typ := range []byte{protocol.MsgQuery, protocol.MsgParse, protocol.MsgDescribe, protocol.MsgClose, protocol.MsgSync, 'F', 'd'} {
		t.Run(string(rune(typ)), func(t *testing.T) { blockedBeforeAuth(t, typ) })
	}
}

func blockedBeforeAuth(t *testing.T, typ byte) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var backendSawMessage atomic.Bool
	go func() {
		c, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer c.Close()
		_, err := protocol.ReadStartupPacket(c)
		if err != nil {
			return
		}
		// Send AuthenticationCleartextPassword (code=3), NOT AuthenticationOk (code=0)
		payload := make([]byte, 4)
		binary.BigEndian.PutUint32(payload, 3)
		_, _ = (&protocol.Packet{
			Type:    protocol.BackendAuthentication,
			Length:  8,
			Payload: payload,
		}).WriteTo(c)

		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		pkt, readErr := protocol.ReadPacket(c)
		if readErr == nil && pkt != nil {
			backendSawMessage.Store(true)
		}
	}()

	srv, cancel := startProxyForAuthTest(t, ln.Addr().String())
	defer cancel()

	conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := protocol.BuildStartupPacket(map[string]string{"user": "alice"}).WriteTo(conn); err != nil {
		t.Fatal(err)
	}

	authReq, err := protocol.ReadPacket(conn)
	if err != nil || authReq.Type != protocol.BackendAuthentication {
		t.Fatalf("expected BackendAuthentication, got %v %v", authReq, err)
	}

	// Send the message before AuthenticationOk is received.
	query := "SELECT 1\x00"
	qPkt := &protocol.Packet{
		Type:    typ,
		Length:  int32(len(query) + 4),
		Payload: []byte(query),
	}
	if _, err := qPkt.WriteTo(conn); err != nil {
		t.Fatal(err)
	}

	errResp, err := protocol.ReadPacket(conn)
	if err != nil {
		t.Fatalf("expected pre-auth ErrorResponse, got %v", err)
	}
	if errResp.Type != protocol.BackendErrorResponse {
		t.Fatalf("expected ErrorResponse 'E', got 0x%02x", errResp.Type)
	}
	fields, err := protocol.ParseErrorResponse(errResp)
	if err != nil {
		t.Fatalf("ParseErrorResponse failed: %v", err)
	}
	if fields.Code != "28000" {
		t.Fatalf("expected SQLSTATE 28000, got %q (%s)", fields.Code, fields.Message)
	}

	time.Sleep(100 * time.Millisecond)
	if backendSawMessage.Load() {
		t.Fatal("backend should never receive this message before AuthenticationOk")
	}
}
