package proxy

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/omakasekim/Pyx/pkg/gatekeeper"
	"github.com/omakasekim/Pyx/pkg/protocol"
)

// segment is SQL forwarded to the backend: a whole simple-query message, or
// the statement of one extended-protocol Execute.
type segment struct {
	simple bool
	sql    string
}

// pendingQuery is the work between two ReadyForQuery messages: one simple
// query, or the extended-protocol messages up to a Sync.
type pendingQuery struct {
	startedAt time.Time
	segs      []segment
	// after is the session state Pyx assumed once this work succeeds.
	after *gatekeeper.SessionState
	// done counts statements the backend completed (CommandComplete,
	// EmptyQueryResponse, PortalSuspended) before its first ErrorResponse.
	done   int
	failed bool
	failAt int
	// deferredErr is a Pyx refusal sent to the client just before ReadyForQuery.
	deferredErr *gatekeeper.Hazard
	// lookup, when set, marks Pyx's own catalog query, whose answer the
	// backend pump consumes instead of relaying.
	lookup *catalogLookup
	// inCopy is set while the server reads COPY data for an extended-protocol
	// COPY in this batch and the client has not ended it: it ignores Sync then.
	inCopy bool
	// copyEnded is set once the client sent CopyDone or CopyFail for it.
	copyEnded bool
}

// ignoresSync reports whether the server, having answered q with
// CopyInResponse, swallowed the Sync that ended q.
func (q *pendingQuery) ignoresSync() bool {
	return q.lookup == nil && !q.copyEnded && len(q.segs) > 0 && !q.segs[len(q.segs)-1].simple
}

type portalInfo struct {
	stmt string
	gen  uint64 // stateGen when the portal was bound and inspected
}

type connSession struct {
	clientAddr string
	user       string
	database   string
	appName    string

	// clientWriteMu orders every write to the client. It is taken before stateMu.
	clientWriteMu sync.Mutex
	authenticated atomic.Bool
	// startupDone is set at the first ReadyForQuery after login.
	startupDone atomic.Bool
	// lookupsQueued counts catalog lookups in pending.
	lookupsQueued atomic.Int32
	// backendGone is closed when the backend pump returns.
	backendGone chan struct{}

	stateMu  sync.Mutex
	txStatus byte
	// confirmed is the session state after every message the backend has
	// answered with ReadyForQuery. sqlSession is confirmed plus everything
	// forwarded since, assumed to succeed; queries are inspected against it.
	confirmed  *gatekeeper.SessionState
	sqlSession *gatekeeper.SessionState
	// stateGen changes whenever sqlSession does.
	stateGen      uint64
	pending       []*pendingQuery
	open          *pendingQuery // extended messages forwarded since the last Sync
	preparedStmts map[string]string
	portals       map[string]portalInfo

	// Accessed solely by pumpClientToBackend
	skipUntilSync     bool
	extendedForwarded bool
	answeredDirect    bool
	deferredErr       *gatekeeper.Hazard
	// funcs maps the OIDs of allowlisted FunctionCall targets to their
	// names; nil until the first FunctionCall looks them up.
	funcs map[uint32]string
}

func newConnSession(clientAddr string) *connSession {
	return &connSession{
		clientAddr:    clientAddr,
		txStatus:      protocol.TxIdle,
		confirmed:     gatekeeper.NewSessionState(),
		sqlSession:    gatekeeper.NewSessionState(),
		open:          &pendingQuery{},
		preparedStmts: make(map[string]string),
		portals:       make(map[string]portalInfo),
		backendGone:   make(chan struct{}),
	}
}

func (cs *connSession) getTxStatus() byte {
	cs.stateMu.Lock()
	st := cs.txStatus
	cs.stateMu.Unlock()
	if st == 0 {
		return protocol.TxIdle
	}
	return st
}

func (cs *connSession) writeClientPackets(client net.Conn, pkts ...*protocol.Packet) error {
	cs.clientWriteMu.Lock()
	defer cs.clientWriteMu.Unlock()
	return writePackets(client, pkts)
}

func writePackets(client net.Conn, pkts []*protocol.Packet) error {
	for _, p := range pkts {
		if _, err := p.WriteTo(client); err != nil {
			return err
		}
	}
	return nil
}

// answerIfIdle writes pkts to the client when nothing forwarded is still
// waiting for the backend; otherwise it writes nothing and reports false, and
// the caller must queue the answer behind the backend's.
func (cs *connSession) answerIfIdle(client net.Conn, pkts ...*protocol.Packet) (bool, error) {
	cs.clientWriteMu.Lock()
	defer cs.clientWriteMu.Unlock()
	cs.stateMu.Lock()
	idle := len(cs.pending) == 0 && !cs.extendedForwarded && len(cs.open.segs) == 0
	cs.stateMu.Unlock()
	if !idle {
		return false, nil
	}
	return true, writePackets(client, pkts)
}

// snapshot returns a copy of the speculative state and its generation.
func (cs *connSession) snapshot() (*gatekeeper.SessionState, uint64) {
	cs.stateMu.Lock()
	defer cs.stateMu.Unlock()
	return cs.sqlSession.Clone(), cs.stateGen
}

// queueLocked closes the open extended work, adds seg (if any) and queues it
// for the next ReadyForQuery. Callers hold stateMu and have already applied
// the work to sqlSession.
func (cs *connSession) queueLocked(deferred *gatekeeper.Hazard) {
	q := cs.open
	cs.open = &pendingQuery{}
	q.startedAt = time.Now()
	q.deferredErr = deferred
	q.after = cs.sqlSession.Clone()
	cs.pending = append(cs.pending, q)
	cs.stateGen++
}

// forwardSimple records an allowed simple query.
func (cs *connSession) forwardSimple(query string) {
	cs.stateMu.Lock()
	defer cs.stateMu.Unlock()
	cs.open.segs = append(cs.open.segs, segment{simple: true, sql: query})
	cs.sqlSession.ApplySQL(query)
	cs.queueLocked(nil)
}

// forwardExecute records an Execute of sql ("" when the portal is unknown).
func (cs *connSession) forwardExecute(sql string) {
	cs.stateMu.Lock()
	defer cs.stateMu.Unlock()
	cs.open.segs = append(cs.open.segs, segment{sql: sql})
	cs.open.copyEnded = false
	cs.sqlSession.ApplyPipelineStatement(sql)
	cs.stateGen++
}

// forwardSync records a Sync (or another message the backend answers with
// ReadyForQuery) and the refusal, if any, to send before that ReadyForQuery.
func (cs *connSession) forwardSync(deferred *gatekeeper.Hazard) {
	cs.stateMu.Lock()
	defer cs.stateMu.Unlock()
	cs.sqlSession.EndPipeline()
	cs.queueLocked(deferred)
}

// noteCopyIn handles CopyInResponse. libpq sends Sync right behind an
// extended-protocol COPY, and PostgreSQL ignores a Sync that arrives while it
// reads COPY data, so that Sync gets no ReadyForQuery: its batch goes on until
// the Sync after CopyDone.
func (cs *connSession) noteCopyIn() {
	cs.stateMu.Lock()
	defer cs.stateMu.Unlock()
	for len(cs.pending) > 0 {
		q := cs.pending[0]
		if !q.ignoresSync() {
			return
		}
		cs.pending[0] = nil
		cs.pending = cs.pending[1:]
		next := cs.open
		if len(cs.pending) > 0 {
			next = cs.pending[0]
		}
		next.segs = append(q.segs, next.segs...)
		next.done += q.done
		if next.deferredErr == nil {
			next.deferredErr = q.deferredErr
		}
	}
	cs.open.inCopy = !cs.open.copyEnded
}

// noteCopyEnd handles the client's CopyDone or CopyFail.
func (cs *connSession) noteCopyEnd() {
	cs.stateMu.Lock()
	defer cs.stateMu.Unlock()
	if len(cs.open.segs) > 0 {
		cs.open.copyEnded = true
		cs.open.inCopy = false
	}
}

// syncSwallowed reports whether the server will ignore a Sync sent now.
func (cs *connSession) syncSwallowed() bool {
	cs.stateMu.Lock()
	defer cs.stateMu.Unlock()
	return cs.open.inCopy
}

// noteResponse counts a backend message that completes or fails a statement.
func (cs *connSession) noteResponse(pktType byte) {
	if !cs.authenticated.Load() {
		return
	}
	switch pktType {
	case backendCopyInResponse:
		cs.noteCopyIn()
		return
	case protocol.BackendCommandComplete, protocol.BackendEmptyQueryResponse, protocol.BackendPortalSuspended, protocol.BackendErrorResponse:
	default:
		return
	}
	cs.stateMu.Lock()
	q := cs.open
	if len(cs.pending) > 0 {
		q = cs.pending[0]
	}
	if !q.failed {
		if pktType == protocol.BackendErrorResponse {
			q.failed = true
			q.inCopy = false
			q.failAt = q.done
		} else {
			q.done++
		}
	}
	cs.stateMu.Unlock()
}

// settleLocked handles ReadyForQuery: the head of the queue is done. Its real
// outcome (which statement failed, if any, and the transaction status) becomes
// the confirmed state, and the speculative state is rebuilt on top of it when
// it differs from what Pyx assumed.
func (cs *connSession) settleLocked(txStatus byte, statusOK bool) *pendingQuery {
	var head *pendingQuery
	if len(cs.pending) > 0 {
		head = cs.pending[0]
		cs.pending[0] = nil
		cs.pending = cs.pending[1:]
	}
	assumed := cs.confirmed
	if head != nil {
		assumed = head.after
	}
	var st *gatekeeper.SessionState
	if head != nil && head.failed {
		st = cs.confirmed.Clone()
		replay(st, head)
	} else {
		st = assumed.Clone()
	}
	if statusOK {
		cs.txStatus = txStatus
		switch txStatus {
		case protocol.TxIdle:
			st.EndTransaction(true)
		case protocol.TxInBlock:
			st.InTransaction = true
		case protocol.TxFailed:
			st.InTransaction = true
			// A later COMMIT of this block is a rollback.
			st.TxFailed = true
		}
	}
	cs.confirmed = st
	if (head == nil || !head.failed) && st.Equal(assumed) {
		return head
	}
	cur := st.Clone()
	for _, q := range cs.pending {
		if q.lookup == nil {
			replay(cur, q)
		}
		q.after = cur.Clone()
	}
	for _, seg := range cs.open.segs {
		cur.ApplyPipelineStatement(seg.sql)
	}
	cs.sqlSession = cur
	cs.stateGen++
	return head
}

// replay applies q to st as the backend ran it: up to the failing statement,
// if one failed, then the failure.
func replay(st *gatekeeper.SessionState, q *pendingQuery) {
	failAt := -1
	if q.failed {
		failAt = q.failAt
	}
	done := 0
	for _, seg := range q.segs {
		if seg.simple {
			// A simple query is always the last segment of its pendingQuery.
			stmts := gatekeeper.LexStatements(seg.sql)
			st.BeginMessage(len(stmts))
			if len(stmts) == 0 {
				done++ // EmptyQueryResponse
			}
			for _, stmt := range stmts {
				if done == failAt {
					break
				}
				st.ApplyTokens(stmt.Tokens)
				done++
			}
			if failAt >= 0 && done >= failAt {
				st.FailStatement()
			}
			st.EndMessage()
			return
		}
		if done == failAt {
			st.FailStatement()
			st.EndPipeline()
			return
		}
		st.ApplyPipelineStatement(seg.sql)
		done++
	}
	if failAt >= 0 {
		// The error came after the last Execute: from Parse or Bind, or from
		// the commit at Sync.
		st.FailStatement()
	}
	st.EndPipeline()
}
