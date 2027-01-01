package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/omakasekim/Pyx/pkg/gatekeeper"
	"github.com/omakasekim/Pyx/pkg/protocol"
)

type Config struct {
	ListenAddr  string
	TargetAddr  string
	StrictMode  bool
	Policy      *gatekeeper.Policy
	Verbose     bool
	AuditWriter io.Writer
	MetricsAddr string
	// MaxBackendMessage caps one backend-to-client message body in bytes.
	// Zero means DefaultMaxBackendMessage. Large messages are streamed, not
	// buffered, so the cap bounds wire framing, not memory.
	MaxBackendMessage int
	// LoginTimeout bounds the time from accepting a connection to the
	// backend's AuthenticationOk. Zero means DefaultLoginTimeout.
	LoginTimeout time.Duration
}

// DefaultLoginTimeout is PostgreSQL's default authentication_timeout.
const DefaultLoginTimeout = 60 * time.Second

// DefaultMaxBackendMessage is 1 GiB, PostgreSQL's own limit on one value.
const DefaultMaxBackendMessage = 1 << 30

// streamThreshold is the body size above which a backend message Pyx does not
// need to parse is copied to the client as it arrives.
const streamThreshold = 64 << 10

type Server struct {
	cfg       Config
	gk        *gatekeeper.Gatekeeper
	collector *metricsCollector
	audit     *auditLogger
	funcAllow *functionAllowlist

	mu              sync.Mutex
	listener        net.Listener
	metricsListener net.Listener
	metricsServer   *http.Server
	conns           map[net.Conn]struct{}
	closed          bool

	readyOnce  sync.Once
	readyCh    chan struct{}
	shutdownCh chan struct{}
	connWG     sync.WaitGroup
}

func NewServer(cfg Config) *Server {
	pol := gatekeeper.DefaultPolicy(cfg.StrictMode)
	if cfg.Policy != nil {
		pol = *cfg.Policy
	}
	return &Server{
		cfg:        cfg,
		gk:         gatekeeper.NewWithPolicy(pol),
		collector:  newMetricsCollector(pol.StrictMode),
		audit:      newAuditLogger(cfg.AuditWriter),
		funcAllow:  newFunctionAllowlist(pol.AllowFunctionCalls),
		conns:      make(map[net.Conn]struct{}),
		readyCh:    make(chan struct{}),
		shutdownCh: make(chan struct{}),
	}
}

// GetMetrics returns a thread-safe snapshot of proxy telemetry and latency statistics.
func (s *Server) GetMetrics() Metrics {
	m := s.collector.Snapshot()
	m.AuditWriteErrors = s.audit.writeErrors()
	return m
}

// Ready returns a channel that is closed once the TCP listener (and optional metrics server) is bound.
func (s *Server) Ready() <-chan struct{} {
	return s.readyCh
}

// Addr returns the bound proxy TCP listener address, or nil if not started.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// MetricsAddr returns the bound HTTP metrics listener address, or nil if disabled/not started.
func (s *Server) MetricsAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.metricsListener == nil {
		return nil
	}
	return s.metricsListener.Addr()
}

// Start launches the TCP wire proxy listener and optional HTTP metrics endpoint.
func (s *Server) Start(ctx context.Context) error {
	l, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("failed to bind proxy listener: %w", err)
	}

	var ml net.Listener
	var msrv *http.Server
	if s.cfg.MetricsAddr != "" {
		ml, err = net.Listen("tcp", s.cfg.MetricsAddr)
		if err != nil {
			_ = l.Close()
			return fmt.Errorf("failed to bind metrics listener: %w", err)
		}
		msrv = s.buildMetricsHTTPServer()
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = l.Close()
		if ml != nil {
			_ = ml.Close()
		}
		return nil
	}
	s.listener = l
	s.metricsListener = ml
	s.metricsServer = msrv
	s.mu.Unlock()

	if msrv != nil && ml != nil {
		go func() {
			if serveErr := msrv.Serve(ml); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				if s.cfg.Verbose {
					log.Printf("[pyx] metrics HTTP server error: %v", serveErr)
				}
			}
		}()
	}

	s.readyOnce.Do(func() { close(s.readyCh) })

	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.shutdownCh:
		}
	}()

	return s.acceptLoop(ctx, l)
}

func (s *Server) acceptLoop(ctx context.Context, l net.Listener) error {
	const maxDelay = time.Second
	var delay time.Duration
	for {
		clientConn, err := l.Accept()
		if err != nil {
			select {
			case <-s.shutdownCh:
				s.connWG.Wait()
				return nil
			case <-ctx.Done():
				s.connWG.Wait()
				return nil
			default:
			}
			if !temporaryAcceptError(err) {
				// Without a listener the server is over; do not wait for
				// clients to leave on their own.
				_ = s.Close()
				s.connWG.Wait()
				return err
			}
			// Out of file descriptors, or a client that left early: the
			// listener is still good, so try again shortly.
			delay = min(max(2*delay, 5*time.Millisecond), maxDelay)
			log.Printf("[pyx] accept error, retrying in %v: %v", delay, err)
			select {
			case <-time.After(delay):
			case <-s.shutdownCh:
			}
			continue
		}
		delay = 0

		s.collector.totalConnections.Add(1)
		s.collector.activeConnections.Add(1)
		s.trackConn(clientConn, true)

		s.connWG.Add(1)
		go func(c net.Conn) {
			defer s.connWG.Done()
			defer s.collector.activeConnections.Add(-1)
			if err := contain(func() error { s.handleConnection(c); return nil }); err != nil {
				log.Printf("[pyx] connection from %s closed: %v", c.RemoteAddr(), err)
			}
		}(clientConn)
	}
}

func temporaryAcceptError(err error) bool {
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.ECONNABORTED, syscall.ECONNRESET, syscall.EINTR} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// contain turns a panic in f into an error, so a bug met on one connection
// closes that connection and not the proxy.
func contain(f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error: %v\n%s", r, debug.Stack())
		}
	}()
	return f()
}

func (s *Server) buildMetricsHTTPServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		snap := s.GetMetrics()
		data, err := snap.MarshalJSONReport()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		_, _ = w.Write([]byte("\n"))
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		snap := s.GetMetrics()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":             "ok",
			"mode":               snap.Mode,
			"active_connections": snap.ActiveConnections,
			"total_queries":      snap.TotalQueries,
			"blocked_queries":    snap.BlockedQueries,
		})
	})
	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.shutdownCh)

	l := s.listener
	msrv := s.metricsServer
	ml := s.metricsListener
	conns := s.conns
	s.conns = make(map[net.Conn]struct{})
	s.mu.Unlock()

	if l != nil {
		_ = l.Close()
	}
	if msrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = msrv.Shutdown(shutCtx)
		cancel()
	} else if ml != nil {
		_ = ml.Close()
	}
	for c := range conns {
		_ = c.Close()
	}
	return nil
}

func (s *Server) trackConn(c net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		if add {
			_ = c.Close()
		}
		return
	}
	if add {
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
}

func (s *Server) handleConnection(client net.Conn) {
	defer func() {
		_ = client.Close()
		s.trackConn(client, false)
	}()

	loginTimeout := s.cfg.LoginTimeout
	if loginTimeout <= 0 {
		loginTimeout = DefaultLoginTimeout
	}
	// Lifted by the backend pump at AuthenticationOk.
	_ = client.SetDeadline(time.Now().Add(loginTimeout))

	// The backend is dialled only for a valid startup packet, so clients that
	// say nothing cannot use up PostgreSQL's connection slots.
	sess := newConnSession(client.RemoteAddr().String())
	clientReader := bufio.NewReaderSize(client, 16*1024)
	startupPkt, isCancel, err := s.readStartup(clientReader, client, sess)
	if err != nil {
		return
	}

	backend, err := net.DialTimeout("tcp", s.cfg.TargetAddr, 5*time.Second)
	if err != nil {
		if s.cfg.Verbose {
			log.Printf("[pyx] failed to connect to postgres backend at %s: %v", s.cfg.TargetAddr, err)
		}
		errPkt := protocol.BuildErrorResponse("FATAL", "08001", "Pyx proxy cannot connect to postgres target", err.Error())
		_, _ = errPkt.WriteTo(client)
		return
	}
	defer backend.Close()
	s.trackConn(backend, true)
	defer s.trackConn(backend, false)

	if _, err := startupPkt.WriteTo(backend); err != nil {
		return
	}
	if isCancel {
		// PostgreSQL closes the connection once the cancel signal is sent, and
		// clients wait for that before they reuse the cancelled session.
		_ = backend.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.Copy(io.Discard, io.LimitReader(backend, 1024))
		return
	}
	backendReader := bufio.NewReaderSize(backend, 16*1024)

	// Bidirectional framed pumping with serialized client writes.
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		defer close(sess.backendGone)
		errCh <- s.runPump(sess, func() error { return s.pumpBackendToClient(backendReader, client, sess) })
	}()

	go func() {
		defer wg.Done()
		errCh <- s.runPump(sess, func() error { return s.pumpClientToBackend(clientReader, client, backend, sess) })
	}()

	<-errCh
	_ = client.Close()
	_ = backend.Close()
	wg.Wait()
}

func (s *Server) runPump(sess *connSession, pump func() error) error {
	panicked := true
	err := contain(func() error {
		err := pump()
		panicked = false
		return err
	})
	if panicked {
		log.Printf("[pyx] connection from %s closed: %v", sess.clientAddr, err)
	}
	return err
}

// readStartup answers encryption requests and returns the packet to forward:
// a CancelRequest or a validated StartupMessage.
func (s *Server) readStartup(clientReader io.Reader, client net.Conn, sess *connSession) (pkt *protocol.Packet, isCancel bool, err error) {
	for attempt := 0; attempt < 4; attempt++ {
		startupPkt, err := protocol.ReadStartupPacket(clientReader)
		if err != nil {
			return nil, false, err
		}

		if code, ok := protocol.StartupCode(startupPkt); ok {
			switch code {
			case protocol.SSLRequestCode, protocol.GSSENCRequestCode:
				if _, err := client.Write([]byte{'N'}); err != nil {
					return nil, false, err
				}
				continue

			case protocol.CancelRequestCode:
				return startupPkt, true, nil
			}
		}

		params, strictErr := protocol.ParseStartupParamsStrict(startupPkt)
		if strictErr != nil {
			errPkt := protocol.BuildErrorResponse(
				"FATAL",
				"08P01",
				"startup packet rejected by Pyx auth-state validator",
				strictErr.Error(),
			)
			_ = sess.writeClientPackets(client, errPkt)
			return nil, false, strictErr
		}
		sess.user = params["user"]
		sess.database = params["database"]
		sess.appName = params["application_name"]
		sess.confirmed.ApplyStartupOptions(params)
		sess.sqlSession.ApplyStartupOptions(params)
		return startupPkt, false, nil
	}
	return nil, false, errors.New("too many startup negotiation requests")
}

// streamToClient relays a message body straight from the backend under the
// client write lock, so injected packets cannot interleave with it.
func (cs *connSession) streamToClient(client net.Conn, backendReader io.Reader, pktType byte, bodyLen int) error {
	cs.clientWriteMu.Lock()
	defer cs.clientWriteMu.Unlock()
	if err := protocol.WriteHeader(client, pktType, bodyLen); err != nil {
		return err
	}
	_, err := io.CopyN(client, backendReader, int64(bodyLen))
	return err
}

func (s *Server) pumpBackendToClient(backendReader io.Reader, client net.Conn, sess *connSession) error {
	maxBody := s.cfg.MaxBackendMessage
	if maxBody <= 0 {
		maxBody = DefaultMaxBackendMessage
	}
	for {
		pktType, bodyLen, err := protocol.ReadHeader(backendReader)
		if err == nil && bodyLen > maxBody {
			err = fmt.Errorf("backend message %q of %d bytes exceeds --max-backend-message %d: %w", pktType, bodyLen, maxBody, protocol.ErrInvalidPacketLen)
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if lk := sess.headLookup(); lk != nil && lookupMessage(pktType) {
			if err := sess.consumeLookup(lk, backendReader, pktType, bodyLen); err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
					return nil
				}
				return err
			}
			continue
		}
		sess.noteResponse(pktType)
		// Only Authentication and ReadyForQuery bodies are parsed; anything else
		// large (DataRow, CopyData) is relayed without buffering.
		if bodyLen > streamThreshold && pktType != protocol.BackendAuthentication && pktType != protocol.BackendReadyForQuery {
			if err := sess.streamToClient(client, backendReader, pktType, bodyLen); err != nil {
				return err
			}
			continue
		}
		pkt, err := protocol.ReadBody(backendReader, pktType, bodyLen)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		if pkt.Type == protocol.BackendAuthentication {
			if code, ok := protocol.ExtractAuthCode(pkt); ok && code == protocol.AuthOk {
				sess.authenticated.Store(true)
				_ = client.SetDeadline(time.Time{})
			}
		}

		if pkt.Type == protocol.BackendReadyForQuery {
			if sess.authenticated.Load() {
				sess.startupDone.Store(true)
			}
			if err := s.relayReadyForQuery(client, sess, pkt); err != nil {
				return err
			}
			continue
		}

		if writeErr := sess.writeClientPackets(client, pkt); writeErr != nil {
			return writeErr
		}
	}
}

// relayReadyForQuery settles the oldest pending work and relays the
// ReadyForQuery, preceded by a queued Pyx refusal if there is one. The client
// write lock is held throughout, so a refusal answered directly by the client
// pump can never overtake it.
func (s *Server) relayReadyForQuery(client net.Conn, sess *connSession, pkt *protocol.Packet) error {
	txStatus, statusErr := pkt.ExtractReadyForQuery()
	sess.clientWriteMu.Lock()
	defer sess.clientWriteMu.Unlock()
	sess.stateMu.Lock()
	head := sess.settleLocked(txStatus, statusErr == nil)
	sess.stateMu.Unlock()
	if head == nil {
		return writePackets(client, []*protocol.Packet{pkt})
	}
	s.collector.backendLatency.Observe(time.Since(head.startedAt))
	if h := head.deferredErr; h != nil {
		errPkt := protocol.BuildErrorResponse(h.WireSeverity(), h.SQLState, h.Message, h.Detail)
		return writePackets(client, []*protocol.Packet{errPkt, pkt})
	}
	return writePackets(client, []*protocol.Packet{pkt})
}

// MaxClientCopyData caps one client CopyData message after login. Such
// messages are streamed to the backend, so the cap bounds framing, not memory.
// PostgreSQL itself accepts CopyData up to 1 GiB.
const MaxClientCopyData = 1 << 30

// msgFunctionCall is the legacy fast-path FunctionCall message.
const msgFunctionCall = 'F'

const (
	msgCopyDone           = 'c'
	msgCopyFail           = 'f'
	backendCopyInResponse = 'G'
)

// refuse answers a refused simple query. When earlier work is still waiting
// for the backend, the refusal is queued behind it by forwarding a Sync, which
// the backend answers with a ReadyForQuery and nothing else.
func (s *Server) refuse(client, backend net.Conn, sess *connSession, h gatekeeper.Hazard) error {
	errPkt := protocol.BuildErrorResponse(h.WireSeverity(), h.SQLState, h.Message, h.Detail)
	answered, err := sess.answerIfIdle(client, errPkt, protocol.BuildReadyForQuery(sess.getTxStatus()))
	if err != nil || answered {
		return err
	}
	hCopy := h
	sess.forwardSync(&hCopy)
	_, err = protocol.BuildSyncPacket().WriteTo(backend)
	return err
}

// refuseExtended starts skipping extended messages until Sync. The refusal is
// sent at once if nothing was forwarded, or else just before the backend's
// ReadyForQuery for that Sync.
func (s *Server) refuseExtended(client net.Conn, sess *connSession, h gatekeeper.Hazard) error {
	sess.skipUntilSync = true
	errPkt := protocol.BuildErrorResponse(h.WireSeverity(), h.SQLState, h.Message, h.Detail)
	answered, err := sess.answerIfIdle(client, errPkt)
	if err != nil {
		return err
	}
	sess.answeredDirect = answered
	if !answered {
		hCopy := h
		sess.deferredErr = &hCopy
	}
	return nil
}

func (s *Server) pumpClientToBackend(clientReader io.Reader, client, backend net.Conn, sess *connSession) error {
	for {
		pktType, bodyLen, err := protocol.ReadHeader(clientReader)
		if err == nil {
			// The auth state is read after the header arrives: a client sends its
			// next message only once it has seen AuthenticationOk.
			authed := sess.authenticated.Load()
			limit := protocol.MaxMessageSize
			if !authed {
				limit = protocol.MaxPreAuthMessageSize
			} else if pktType == protocol.MsgCopyData {
				limit = MaxClientCopyData
			}
			if bodyLen > limit {
				errPkt := protocol.BuildErrorResponse("FATAL", "08P01",
					fmt.Sprintf("message of %d bytes exceeds the %d-byte limit", bodyLen, limit), "")
				_ = sess.writeClientPackets(client, errPkt)
				return fmt.Errorf("client message %q of %d bytes over limit %d: %w", pktType, bodyLen, limit, protocol.ErrInvalidPacketLen)
			}
			// Pyx never parses CopyData, so a large one is relayed as it arrives.
			if authed && pktType == protocol.MsgCopyData && bodyLen > streamThreshold {
				if err := protocol.WriteHeader(backend, pktType, bodyLen); err != nil {
					return err
				}
				if _, err := io.CopyN(backend, clientReader, int64(bodyLen)); err != nil {
					if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
						return nil
					}
					return err
				}
				continue
			}
		}
		var pkt *protocol.Packet
		if err == nil {
			pkt, err = protocol.ReadBody(clientReader, pktType, bodyLen)
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		// Until the backend says AuthenticationOk, only authentication replies and
		// Terminate go through. An allowlist also covers message types added later.
		if !sess.authenticated.Load() && pkt.Type != protocol.MsgPassword && pkt.Type != protocol.MsgTerminate {
			errPkt := protocol.BuildErrorResponse(
				"FATAL",
				"28000",
				"message rejected before backend AuthenticationOk",
				"Pyx forwards only authentication messages until the backend accepts the login",
			)
			_ = sess.writeClientPackets(client, errPkt)
			return errors.New("client sent a non-authentication message prior to AuthenticationOk")
		}

		switch pkt.Type {
		case protocol.MsgQuery:
			// Simple query resets any stale extended-query skip state.
			sess.skipUntilSync = false
			sess.extendedForwarded = false
			sess.answeredDirect = false
			sess.deferredErr = nil

			s.collector.totalQueries.Add(1)
			s.collector.simpleQueries.Add(1)

			query, qErr := pkt.ExtractQuery()
			if qErr == nil && query != "" {
				hazards, inspectDur, _ := s.inspect(sess, query)

				if len(hazards) > 0 {
					s.collector.RecordHazards(hazards)
					if s.cfg.Verbose {
						log.Printf("[pyx-alert] Query hazard intercepted from %s:\n%s\nSQL: %s",
							sess.clientAddr, gatekeeper.FormatHazards(hazards), query)
					}

					block, h := s.gk.ShouldBlock(hazards)
					if block {
						s.collector.blockedQueries.Add(1)
						s.emitAudit(sess, "Query", "", "BLOCK", inspectDur, query, hazards)
						if s.cfg.Verbose {
							log.Printf("[pyx-blocked] Strict mode active: returning SQLSTATE %s to client", h.SQLState)
						}
						if err := s.refuse(client, backend, sess, h); err != nil {
							return err
						}
						continue
					}

					s.collector.allowedQueries.Add(1)
					s.collector.auditAlertQueries.Add(1)
					s.emitAudit(sess, "Query", "", "AUDIT", inspectDur, query, hazards)
				} else {
					s.collector.allowedQueries.Add(1)
					s.emitAudit(sess, "Query", "", "ALLOW", inspectDur, query, nil)
				}
			} else {
				query = ""
			}
			sess.forwardSimple(query)

			if _, writeErr := pkt.WriteTo(backend); writeErr != nil {
				return writeErr
			}

		case protocol.MsgParse:
			if sess.skipUntilSync {
				continue
			}

			s.collector.totalQueries.Add(1)
			s.collector.extendedQueries.Add(1)

			stmtName, query, _, pErr := pkt.ExtractParse()
			if pErr == nil && query != "" {
				hazards, inspectDur, _ := s.inspect(sess, query)

				if len(hazards) > 0 {
					s.collector.RecordHazards(hazards)
					if s.cfg.Verbose {
						log.Printf("[pyx-alert] Parse(%q) hazard intercepted from %s:\n%s\nSQL: %s",
							stmtName, sess.clientAddr, gatekeeper.FormatHazards(hazards), query)
					}

					block, h := s.gk.ShouldBlock(hazards)
					if block {
						s.collector.blockedQueries.Add(1)
						s.emitAudit(sess, "Parse", stmtName, "BLOCK", inspectDur, query, hazards)
						if err := s.refuseExtended(client, sess, h); err != nil {
							return err
						}
						continue
					}

					s.collector.allowedQueries.Add(1)
					s.collector.auditAlertQueries.Add(1)
					s.emitAudit(sess, "Parse", stmtName, "AUDIT", inspectDur, query, hazards)
				} else {
					s.collector.allowedQueries.Add(1)
					s.emitAudit(sess, "Parse", stmtName, "ALLOW", inspectDur, query, nil)
				}
			}
			if pErr == nil {
				sess.forwardStmtOp(stmtOp{kind: 'P', name: stmtName, sql: query})
			}

			sess.extendedForwarded = true
			if _, writeErr := pkt.WriteTo(backend); writeErr != nil {
				return writeErr
			}

		case protocol.MsgBind:
			if sess.skipUntilSync {
				continue
			}

			if portalName, stmtName, bErr := pkt.ExtractBind(); bErr == nil {
				sql := sess.statementSQL(stmtName)
				blocked, gen, err := s.reinspect(client, sess, "Bind", stmtName, sql)
				if err != nil {
					return err
				}
				if blocked {
					continue
				}
				sess.stateMu.Lock()
				sess.portals[portalName] = portalInfo{stmt: stmtName, sql: sql, gen: gen}
				sess.stateMu.Unlock()
			}

			sess.extendedForwarded = true
			if _, writeErr := pkt.WriteTo(backend); writeErr != nil {
				return writeErr
			}

		case protocol.MsgExecute:
			if sess.skipUntilSync {
				continue
			}

			sql := ""
			if portalName, _, eErr := pkt.ExtractExecute(); eErr == nil {
				sess.stateMu.Lock()
				portal, known := sess.portals[portalName]
				sql = portal.sql
				stale := known && portal.gen != sess.stateGen
				sess.stateMu.Unlock()
				// Statements executed since the Bind may have changed what this
				// one would be checked against (a SET lock_timeout = 0, say).
				if stale {
					blocked, _, err := s.reinspect(client, sess, "Execute", portal.stmt, sql)
					if err != nil {
						return err
					}
					if blocked {
						continue
					}
				}
			}
			sess.forwardExecute(sql)

			sess.extendedForwarded = true
			if _, writeErr := pkt.WriteTo(backend); writeErr != nil {
				return writeErr
			}

		case protocol.MsgDescribe, protocol.MsgFlush:
			if sess.skipUntilSync {
				continue
			}
			sess.extendedForwarded = true
			if _, writeErr := pkt.WriteTo(backend); writeErr != nil {
				return writeErr
			}

		case protocol.MsgClose:
			if sess.skipUntilSync {
				continue
			}
			if targetType, name, cErr := pkt.ExtractClose(); cErr == nil {
				if targetType == 'S' {
					sess.forwardStmtOp(stmtOp{kind: 'S', name: name})
				} else if targetType == 'P' {
					sess.forwardStmtOp(stmtOp{kind: 'p', name: name})
					sess.stateMu.Lock()
					delete(sess.portals, name)
					sess.stateMu.Unlock()
				}
			}
			sess.extendedForwarded = true
			if _, writeErr := pkt.WriteTo(backend); writeErr != nil {
				return writeErr
			}

		case protocol.MsgSync:
			if sess.syncSwallowed() {
				// The server is reading COPY data and ignores this Sync.
				if _, writeErr := pkt.WriteTo(backend); writeErr != nil {
					return writeErr
				}
				continue
			}
			skipped := sess.skipUntilSync
			direct := sess.answeredDirect
			deferred := sess.deferredErr
			sess.skipUntilSync = false
			sess.answeredDirect = false
			sess.deferredErr = nil
			sess.extendedForwarded = false
			if skipped && direct {
				// The refusal went out already and nothing reached the backend.
				readyPkt := protocol.BuildReadyForQuery(sess.getTxStatus())
				if writeErr := sess.writeClientPackets(client, readyPkt); writeErr != nil {
					return writeErr
				}
				continue
			}
			sess.forwardSync(deferred)
			if _, writeErr := pkt.WriteTo(backend); writeErr != nil {
				return writeErr
			}

		case msgFunctionCall:
			// After an extended-protocol error PostgreSQL ignores every
			// message until Sync, a FunctionCall included.
			if sess.skipUntilSync {
				continue
			}
			// The backend answers a FunctionCall with ReadyForQuery.
			if err := s.handleFunctionCall(client, backend, sess, pkt); err != nil {
				return err
			}

		default:
			if pkt.Type == msgCopyDone || pkt.Type == msgCopyFail {
				sess.noteCopyEnd()
			}
			if _, writeErr := pkt.WriteTo(backend); writeErr != nil {
				return writeErr
			}
		}
	}
}

// inspect checks sql against the session state, and returns the generation of
// that state. A statement that passes only because of a SET the backend has not
// answered yet waits for the answer: if the SET failed, the statement would run
// without the timeout.
func (s *Server) inspect(sess *connSession, sql string) ([]gatekeeper.Hazard, time.Duration, uint64) {
	snap, gen := sess.snapshot()
	t0 := time.Now()
	hazards := s.gk.InspectWithSession(sql, snap)
	inspectDur := time.Since(t0)
	if block, _ := s.gk.ShouldBlock(hazards); !block && sess.stateUnsettled() {
		if needsState, _ := s.gk.ShouldBlock(s.gk.Inspect(sql)); needsState {
			sess.waitSettled()
			snap, gen = sess.snapshot()
			t0 = time.Now()
			hazards = s.gk.InspectWithSession(sql, snap)
			inspectDur = time.Since(t0)
		}
	}
	s.collector.inspectionLatency.Observe(inspectDur)
	return hazards, inspectDur, gen
}

// reinspect checks a prepared statement again against the current session
// state before a Bind or Execute is forwarded. It reports whether the message
// was refused, and the state generation it was checked against.
func (s *Server) reinspect(client net.Conn, sess *connSession, protoMsg, stmtName, sql string) (bool, uint64, error) {
	if sql == "" {
		_, gen := sess.snapshot()
		return false, gen, nil
	}
	hazards, inspectDur, gen := s.inspect(sess, sql)
	block, h := s.gk.ShouldBlock(hazards)
	if !block {
		return false, gen, nil
	}
	s.collector.RecordHazards(hazards)
	s.collector.blockedQueries.Add(1)
	s.emitAudit(sess, protoMsg, stmtName, "BLOCK", inspectDur, sql, hazards)
	return true, gen, s.refuseExtended(client, sess, h)
}

func (s *Server) emitAudit(sess *connSession, protoMsg, stmtName, decision string, inspectDur time.Duration, sql string, hazards []gatekeeper.Hazard) {
	if s.audit == nil {
		return
	}
	s.audit.Log(AuditEvent{
		Timestamp:     time.Now().UTC(),
		ClientAddr:    sess.clientAddr,
		User:          sess.user,
		Database:      sess.database,
		ProtocolMsg:   protoMsg,
		StatementName: stmtName,
		Decision:      decision,
		InspectionUS:  roundUS(float64(inspectDur.Nanoseconds()) / 1000.0),
		SQL:           sql,
		Hazards:       hazards,
	})
}
