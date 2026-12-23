package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

func TestSilentClientIsDisconnected(t *testing.T) {
	mb := startMockPostgresBackend(t, 1)
	defer mb.Close()
	srv, stop := startTestProxy(t, Config{TargetAddr: mb.Addr(), LoginTimeout: 200 * time.Millisecond})
	defer stop()
	for _, half := range [][]byte{nil, {0, 0, 0, 50, 0, 3}} {
		client, err := net.Dial("tcp", srv.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = client.Write(half)
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := client.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			t.Fatalf("silent client still connected: %v", err)
		}
		_ = client.Close()
	}
	// The limit covers the login only.
	client := dialAndHandshake(t, srv.Addr().String(), nil)
	defer client.Close()
	time.Sleep(400 * time.Millisecond)
	sendSimpleQuery(t, client, "SELECT 1")
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type failingListener struct {
	net.Listener
	errs []error
}

func (l *failingListener) Accept() (net.Conn, error) {
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		return nil, err
	}
	return l.Listener.Accept()
}

// Running out of file descriptors once must not stop the proxy.
func TestAcceptSurvivesTemporaryErrors(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mb := startMockPostgresBackend(t, 1)
	defer mb.Close()
	srv := NewServer(Config{TargetAddr: mb.Addr()})
	srv.listener = l
	emfile := &net.OpError{Op: "accept", Err: syscall.EMFILE}
	done := make(chan error, 1)
	go func() { done <- srv.acceptLoop(context.Background(), &failingListener{l, []error{emfile, emfile}}) }()
	client := dialAndHandshake(t, l.Addr().String(), nil)
	defer client.Close()
	sendSimpleQuery(t, client, "SELECT 1")
	_ = srv.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// A dead listener ends the server without waiting for open clients.
	srv = NewServer(Config{TargetAddr: mb.Addr()})
	broken := errors.New("broken")
	if err := srv.acceptLoop(context.Background(), &failingListener{nil, []error{broken}}); !errors.Is(err, broken) {
		t.Fatal(err)
	}
}

func TestContainTurnsPanicsIntoErrors(t *testing.T) {
	err := contain(func() error { panic("boom") })
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("got %v", err)
	}
	if err := contain(func() error { return io.EOF }); err != io.EOF {
		t.Fatalf("got %v", err)
	}
}

// flakyWriter writes half of the second record and fails.
type flakyWriter struct {
	bytes.Buffer
	calls int
}

func (w *flakyWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == 2 {
		n, _ := w.Buffer.Write(p[:len(p)/2])
		return n, syscall.ENOSPC
	}
	return w.Buffer.Write(p)
}

func TestAuditLogReportsLostRecords(t *testing.T) {
	w := &flakyWriter{}
	srv := NewServer(Config{AuditWriter: w})
	for _, sql := range []string{"one", "two", strings.Repeat("é", 2000), "x" + strings.Repeat("é", 2000)} {
		srv.audit.Log(AuditEvent{SQL: sql})
	}
	if n := srv.GetMetrics().AuditWriteErrors; n != 1 {
		t.Fatalf("audit_write_errors = %d, want 1", n)
	}
	var good int
	for _, line := range strings.Split(strings.TrimSpace(w.String()), "\n") {
		var ev AuditEvent
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		good++
		if strings.ContainsRune(ev.SQL, utf8.RuneError) {
			t.Errorf("SQL cut inside a character")
		}
	}
	if good != 3 {
		t.Fatalf("%d readable records, want 3:\n%.300s", good, w.String())
	}
}
