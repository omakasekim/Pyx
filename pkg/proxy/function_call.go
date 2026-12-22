package proxy

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/omakasekim/Pyx/pkg/gatekeeper"
	"github.com/omakasekim/Pyx/pkg/protocol"
)

// LargeObjectFunctions are the pg_catalog functions that libpq and drivers
// call with the wire-protocol FunctionCall message. Every other function is
// refused unless the policy's AllowFunctionCalls names it.
var LargeObjectFunctions = []string{
	"lo_open", "lo_close", "loread", "lowrite",
	"lo_lseek", "lo_lseek64", "lo_creat", "lo_create",
	"lo_tell", "lo_tell64", "lo_truncate", "lo_truncate64", "lo_unlink",
}

// functionAllowlist decides which FunctionCall targets are allowed. A target
// is checked by its schema and name, which Pyx learns from the backend's own
// catalog the first time a connection sends a FunctionCall.
type functionAllowlist struct {
	qualified map[string]bool // "schema.name"
	bare      map[string]bool // "name", in any schema
	lookupSQL string
}

func newFunctionAllowlist(extra []string) *functionAllowlist {
	a := &functionAllowlist{qualified: map[string]bool{}, bare: map[string]bool{}}
	names := map[string]bool{}
	for _, fn := range LargeObjectFunctions {
		a.qualified["pg_catalog."+fn] = true
		names[fn] = true
	}
	for _, fn := range extra {
		fn = strings.TrimSpace(fn)
		if fn == "" {
			continue
		}
		if i := strings.IndexByte(fn, '.'); i >= 0 {
			a.qualified[fn] = true
			names[fn[i+1:]] = true
		} else {
			a.bare[fn] = true
			names[fn] = true
		}
	}
	quoted := make([]string, 0, len(names))
	for n := range names {
		// Policy validation limits names to unquoted identifiers; doubling
		// quotes keeps the literal safe even if that check is bypassed.
		quoted = append(quoted, "'"+strings.ReplaceAll(n, "'", "''")+"'")
	}
	sort.Strings(quoted)
	a.lookupSQL = "/* pyx: FunctionCall allowlist */ SELECT p.oid, n.nspname, p.proname" +
		" FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace" +
		" WHERE p.proname IN (" + strings.Join(quoted, ", ") + ")"
	return a
}

func (a *functionAllowlist) allows(schema, name string) bool {
	return a.qualified[schema+"."+name] || a.bare[name]
}

// catalogLookup is Pyx's own query for the allowlisted functions' OIDs. It
// sits in the pending queue like client work, and the backend pump consumes
// its answer instead of relaying it.
type catalogLookup struct {
	sql    string
	funcs  map[uint32]string // OID -> "schema.name", allowlisted only
	allow  *functionAllowlist
	failed string
	done   chan struct{}
}

// handle consumes one message of the lookup's answer. It reports whether the
// lookup is finished (the message was its ReadyForQuery).
func (lk *catalogLookup) handle(pkt *protocol.Packet) bool {
	switch pkt.Type {
	case protocol.BackendDataRow:
		cols, ok := parseDataRow(pkt.Payload)
		if !ok || len(cols) != 3 {
			lk.failed = "malformed catalog row"
			return false
		}
		oid, err := strconv.ParseUint(cols[0], 10, 32)
		if err != nil {
			lk.failed = "malformed catalog OID"
			return false
		}
		if lk.allow.allows(cols[1], cols[2]) {
			lk.funcs[uint32(oid)] = cols[1] + "." + cols[2]
		}
	case protocol.BackendErrorResponse:
		if lk.failed == "" {
			lk.failed = "catalog lookup failed"
			if f, err := protocol.ParseErrorResponse(pkt); err == nil {
				lk.failed += ": " + f.Code + " " + f.Message
			}
		}
	case protocol.BackendReadyForQuery:
		return true
	}
	return false
}

// parseDataRow decodes a text-format DataRow; NULL columns become "".
func parseDataRow(b []byte) ([]string, bool) {
	if len(b) < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	cols := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if len(b) < 4 {
			return nil, false
		}
		l := int32(binary.BigEndian.Uint32(b))
		b = b[4:]
		if l < 0 {
			cols = append(cols, "")
			continue
		}
		if int(l) > len(b) {
			return nil, false
		}
		cols = append(cols, string(b[:l]))
		b = b[l:]
	}
	return cols, true
}

// lookupMessage is true for backend messages that belong to a lookup's answer;
// asynchronous ones (ParameterStatus, NoticeResponse, NotificationResponse)
// still go to the client.
func lookupMessage(t byte) bool {
	switch t {
	case protocol.BackendRowDescription, protocol.BackendDataRow, protocol.BackendCommandComplete,
		protocol.BackendErrorResponse, protocol.BackendReadyForQuery, protocol.BackendEmptyQueryResponse:
		return true
	}
	return false
}

// headLookup returns the catalog lookup the backend is answering now, if any.
func (cs *connSession) headLookup() *catalogLookup {
	if cs.lookupsQueued.Load() == 0 {
		return nil
	}
	cs.stateMu.Lock()
	defer cs.stateMu.Unlock()
	if len(cs.pending) > 0 {
		return cs.pending[0].lookup
	}
	return nil
}

// finishLookup removes the finished lookup from the head of the queue and
// records the transaction status the backend reported after it.
func (cs *connSession) finishLookup(pkt *protocol.Packet) {
	txStatus, statusErr := pkt.ExtractReadyForQuery()
	cs.stateMu.Lock()
	lk := cs.pending[0].lookup
	cs.pending[0] = nil
	cs.pending = cs.pending[1:]
	if statusErr == nil {
		cs.txStatus = txStatus
		if txStatus == protocol.TxFailed {
			// The lookup failed inside the client's transaction block, which
			// the server has now aborted. Nothing else is queued behind it.
			for _, st := range []*gatekeeper.SessionState{cs.confirmed, cs.sqlSession} {
				st.InTransaction = true
				st.TxFailed = true
			}
			cs.stateGen++
		}
	}
	cs.stateMu.Unlock()
	cs.lookupsQueued.Add(-1)
	close(lk.done)
}

// consumeLookup reads one backend message that answers lk.
func (cs *connSession) consumeLookup(lk *catalogLookup, backendReader io.Reader, pktType byte, bodyLen int) error {
	if bodyLen > streamThreshold {
		// Nothing in the answer is this large; skip it and fail closed.
		lk.failed = "oversized catalog message"
		_, err := io.CopyN(io.Discard, backendReader, int64(bodyLen))
		return err
	}
	pkt, err := protocol.ReadBody(backendReader, pktType, bodyLen)
	if err != nil {
		return err
	}
	if lk.handle(pkt) {
		cs.finishLookup(pkt)
	}
	return nil
}

// resolveFunctions makes sure the session knows the OIDs of its allowlisted
// functions, querying the backend once per connection. It returns why the
// lookup could not be done, or "".
func (s *Server) resolveFunctions(backend net.Conn, sess *connSession) string {
	if sess.funcs != nil {
		return ""
	}
	if !sess.startupDone.Load() {
		return "FunctionCall sent before the server's first ReadyForQuery"
	}
	if sess.extendedForwarded {
		return "FunctionCall sent inside an unfinished extended-query batch (send Sync first)"
	}
	lk := &catalogLookup{
		sql:   s.funcAllow.lookupSQL,
		funcs: map[uint32]string{},
		allow: s.funcAllow,
		done:  make(chan struct{}),
	}
	sess.stateMu.Lock()
	sess.pending = append(sess.pending, &pendingQuery{startedAt: time.Now(), lookup: lk, after: sess.sqlSession.Clone()})
	sess.stateMu.Unlock()
	sess.lookupsQueued.Add(1)
	if _, err := protocol.BuildQueryPacket(lk.sql).WriteTo(backend); err != nil {
		return "could not send the catalog lookup: " + err.Error()
	}
	select {
	case <-lk.done:
	case <-sess.backendGone:
		return "backend connection closed during the catalog lookup"
	}
	if lk.failed != "" {
		return lk.failed
	}
	sess.funcs = lk.funcs
	return ""
}

// handleFunctionCall forwards a FunctionCall whose target is allowlisted and
// refuses every other one, in every mode.
func (s *Server) handleFunctionCall(client, backend net.Conn, sess *connSession, pkt *protocol.Packet) error {
	t0 := time.Now()
	s.collector.totalQueries.Add(1)
	var target, why string
	if len(pkt.Payload) < 4 {
		target, why = "malformed FunctionCall", "message too short to name a function"
	} else {
		oid := binary.BigEndian.Uint32(pkt.Payload[:4])
		target = fmt.Sprintf("function OID %d", oid)
		if why = s.resolveFunctions(backend, sess); why == "" {
			if name, ok := sess.funcs[oid]; ok {
				s.collector.allowedQueries.Add(1)
				s.emitAudit(sess, "FunctionCall", name, "ALLOW", time.Since(t0), "", nil)
				sess.forwardSync(nil)
				_, err := pkt.WriteTo(backend)
				return err
			}
			why = "not a large-object function or in the policy's allow_function_calls"
		}
	}
	h := gatekeeper.Hazard{
		Type:        gatekeeper.HazardFunctionCallDenied,
		Severity:    gatekeeper.SeverityCritical,
		SQLState:    "42501",
		Message:     "Pyx refused a FunctionCall to " + target,
		Detail:      why,
		Remediation: "Call the function from SQL so Pyx can inspect it, or add it to allow_function_calls / --allow-function-call.",
	}
	hazards := []gatekeeper.Hazard{h}
	s.collector.RecordHazards(hazards)
	s.collector.blockedQueries.Add(1)
	s.emitAudit(sess, "FunctionCall", target, "BLOCK", time.Since(t0), "", hazards)
	log.Printf("[pyx-blocked] FunctionCall to %s from %s refused (42501): %s", target, sess.clientAddr, why)
	return s.refuse(client, backend, sess, h)
}
