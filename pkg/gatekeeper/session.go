package gatekeeper

import (
	"strings"
	"time"
)

// SessionState tracks PostgreSQL connection/transaction-scoped safety parameters
// such as lock_timeout across individual statements and multi-statement batches.
type SessionState struct {
	InTransaction         bool
	HasSessionLockTimeout bool
	SessionLockTimeout    time.Duration
	HasLocalLockTimeout   bool
	LocalLockTimeout      time.Duration

	// TxFailed marks a transaction block PostgreSQL has aborted (ReadyForQuery 'E').
	// COMMIT of such a block rolls it back.
	TxFailed bool

	// txStart holds the lock_timeout settings in force before the current
	// transaction block; ROLLBACK restores them because PostgreSQL undoes every
	// SET made inside a rolled-back transaction.
	txStart *lockTimeoutState
	// savepoints holds the settings at each open SAVEPOINT, oldest first.
	savepoints []namedLockTimeoutState

	// implicit is set while a multi-statement simple query runs outside an
	// explicit block: PostgreSQL executes it as one implicit transaction, so a
	// ROLLBACK in it undoes the SETs before it and a BEGIN takes them into the
	// new block. implicitStart holds the settings when that block began.
	implicit      bool
	implicitStart lockTimeoutState
}

type lockTimeoutState struct {
	hasSession bool
	session    time.Duration
	hasLocal   bool
	local      time.Duration
}

type namedLockTimeoutState struct {
	name  string
	state lockTimeoutState
}

func (s *SessionState) captureLockTimeout() lockTimeoutState {
	return lockTimeoutState{
		hasSession: s.HasSessionLockTimeout,
		session:    s.SessionLockTimeout,
		hasLocal:   s.HasLocalLockTimeout,
		local:      s.LocalLockTimeout,
	}
}

func (s *SessionState) restoreLockTimeout(st lockTimeoutState) {
	s.HasSessionLockTimeout = st.hasSession
	s.SessionLockTimeout = st.session
	s.HasLocalLockTimeout = st.hasLocal
	s.LocalLockTimeout = st.local
}

// beginTransaction records the settings a later ROLLBACK must restore.
func (s *SessionState) beginTransaction() {
	if s.InTransaction {
		return // BEGIN inside a block is a no-op in PostgreSQL
	}
	s.InTransaction = true
	s.TxFailed = false
	st := s.captureLockTimeout()
	if s.implicit {
		// Statements already run in the implicit block become part of this one.
		st = s.implicitStart
		s.implicit = false
	}
	s.txStart = &st
	s.savepoints = nil
}

// EndTransaction closes the current transaction block. When committed is false
// every setting made inside the block is undone, as PostgreSQL does.
func (s *SessionState) EndTransaction(committed bool) {
	if s == nil {
		return
	}
	if !committed && s.txStart != nil {
		s.restoreLockTimeout(*s.txStart)
	}
	s.InTransaction = false
	s.TxFailed = false
	s.txStart = nil
	s.savepoints = nil
	s.ResetLocal()
}

func savepointName(t Token) string {
	if t.Kind == TokIdent {
		return t.Raw
	}
	return strings.ToLower(t.Raw)
}

func (s *SessionState) findSavepoint(name string) int {
	for i := len(s.savepoints) - 1; i >= 0; i-- {
		if s.savepoints[i].name == name {
			return i
		}
	}
	return -1
}

// NewSessionState initializes a clean PostgreSQL connection session state.
func NewSessionState() *SessionState {
	return &SessionState{}
}

// Clone returns an independent shallow copy of SessionState for speculative evaluation.
func (s *SessionState) Clone() *SessionState {
	if s == nil {
		return NewSessionState()
	}
	cp := *s
	if s.txStart != nil {
		st := *s.txStart
		cp.txStart = &st
	}
	cp.savepoints = append([]namedLockTimeoutState(nil), s.savepoints...)
	return &cp
}

// EffectiveLockTimeout returns the currently active lock_timeout and whether it was
// explicitly configured in the session or current transaction/batch.
func (s *SessionState) EffectiveLockTimeout() (d time.Duration, configured bool) {
	if s == nil {
		return 0, false
	}
	if s.HasLocalLockTimeout {
		return s.LocalLockTimeout, true
	}
	if s.HasSessionLockTimeout {
		return s.SessionLockTimeout, true
	}
	return 0, false
}

// ResetLocal clears transaction-local parameter overrides (invoked on COMMIT/ROLLBACK
// or when the backend signals ReadyForQuery('I')).
func (s *SessionState) ResetLocal() {
	if s == nil {
		return
	}
	s.HasLocalLockTimeout = false
	s.LocalLockTimeout = 0
}

// ApplySQL parses sql as one simple-query message and applies any transaction
// or lock_timeout state transitions.
func (s *SessionState) ApplySQL(sql string) {
	if s == nil {
		return
	}
	stmts := LexStatements(sql)
	s.BeginMessage(len(stmts))
	for _, stmt := range stmts {
		s.ApplyTokens(stmt.Tokens)
	}
	s.EndMessage()
}

// BeginMessage starts a simple-query message of n statements. Outside an
// explicit block, a message with more than one statement runs as an implicit
// transaction block. Inside an open extended-protocol pipeline the pipeline's
// implicit block continues.
func (s *SessionState) BeginMessage(n int) {
	if s == nil || s.implicit {
		return
	}
	s.implicit = n > 1 && !s.InTransaction
	if s.implicit {
		s.implicitStart = s.captureLockTimeout()
	}
}

// EndMessage ends a simple-query message. Outside an explicit block the
// statements have been committed, which ends any SET LOCAL.
func (s *SessionState) EndMessage() {
	if s == nil {
		return
	}
	s.implicit = false
	if !s.InTransaction {
		s.ResetLocal()
	}
}

// ApplyPipelineStatement applies one statement run by an extended-protocol
// Execute. Outside an explicit block, everything executed up to the next Sync
// runs in one implicit transaction: PostgreSQL commits it at Sync, a ROLLBACK
// in it undoes the SETs before it, and a BEGIN takes them into the new block.
func (s *SessionState) ApplyPipelineStatement(sql string) {
	if s == nil {
		return
	}
	stmts := LexStatements(sql)
	if len(stmts) == 0 {
		return
	}
	s.BeginPipelineStatement()
	// The extended protocol allows one statement per Parse.
	s.ApplyTokens(stmts[0].Tokens)
}

// BeginPipelineStatement opens the pipeline's implicit block, if none is open.
func (s *SessionState) BeginPipelineStatement() {
	if s == nil || s.implicit || s.InTransaction {
		return
	}
	s.implicit = true
	s.implicitStart = s.captureLockTimeout()
}

// EndPipeline handles Sync: an implicit block still open is committed.
func (s *SessionState) EndPipeline() {
	s.EndMessage()
}

// FailStatement records that PostgreSQL reported an error for the statement
// about to run. An explicit block becomes aborted, keeping its settings until
// ROLLBACK; an implicit block is rolled back at once. Every later statement up
// to the end of the message (or the next Sync) is skipped by the server.
func (s *SessionState) FailStatement() {
	if s == nil {
		return
	}
	if s.InTransaction {
		s.TxFailed = true
		return
	}
	if s.implicit {
		s.restoreLockTimeout(s.implicitStart)
		s.implicit = false
	}
	s.ResetLocal()
}

// Equal reports whether two states agree on everything Pyx tracks.
func (s *SessionState) Equal(o *SessionState) bool {
	if s == nil || o == nil {
		return s == o
	}
	if s.InTransaction != o.InTransaction || s.TxFailed != o.TxFailed ||
		s.captureLockTimeout() != o.captureLockTimeout() ||
		s.implicit != o.implicit || s.implicitStart != o.implicitStart ||
		(s.txStart == nil) != (o.txStart == nil) || len(s.savepoints) != len(o.savepoints) {
		return false
	}
	if s.txStart != nil && *s.txStart != *o.txStart {
		return false
	}
	for i := range s.savepoints {
		if s.savepoints[i] != o.savepoints[i] {
			return false
		}
	}
	return true
}

// ApplyTokens updates SessionState based on a single lexed statement's tokens.
func (s *SessionState) ApplyTokens(tokens []Token) {
	if s == nil || len(tokens) == 0 {
		return
	}
	first := tokens[0]
	if first.Kind != TokWord {
		return
	}

	switch first.Upper {
	case "BEGIN":
		s.beginTransaction()
		return

	case "START":
		if len(tokens) >= 2 && tokens[1].Kind == TokWord && tokens[1].Upper == "TRANSACTION" {
			s.beginTransaction()
		}
		return

	case "SAVEPOINT":
		if s.InTransaction && len(tokens) >= 2 && (tokens[1].Kind == TokWord || tokens[1].Kind == TokIdent) {
			s.savepoints = append(s.savepoints, namedLockTimeoutState{name: savepointName(tokens[1]), state: s.captureLockTimeout()})
		}
		return

	case "RELEASE":
		// RELEASE [SAVEPOINT] name destroys name and every later savepoint; settings stay.
		i := 1
		if i < len(tokens) && isWord(tokens[i], "SAVEPOINT") {
			i++
		}
		if i < len(tokens) {
			if idx := s.findSavepoint(savepointName(tokens[i])); idx >= 0 {
				s.savepoints = s.savepoints[:idx]
			}
		}
		return

	case "COMMIT", "END":
		if len(tokens) >= 2 && isWord(tokens[1], "PREPARED") {
			return
		}
		// COMMIT of an aborted block rolls it back.
		s.endTransactionStatement(tokens, !s.TxFailed)
		return

	case "ABORT":
		s.endTransactionStatement(tokens, false)
		return

	case "ROLLBACK":
		i := 1
		if i < len(tokens) && (isWord(tokens[i], "WORK") || isWord(tokens[i], "TRANSACTION")) {
			i++
		}
		if i < len(tokens) && isWord(tokens[i], "PREPARED") {
			return
		}
		// ROLLBACK TO [SAVEPOINT] name keeps the transaction open and the savepoint,
		// undoing every setting made after it.
		if i < len(tokens) && isWord(tokens[i], "TO") {
			i++
			if i < len(tokens) && isWord(tokens[i], "SAVEPOINT") {
				i++
			}
			if i < len(tokens) {
				if idx := s.findSavepoint(savepointName(tokens[i])); idx >= 0 {
					s.restoreLockTimeout(s.savepoints[idx].state)
					s.savepoints = s.savepoints[:idx+1]
					s.TxFailed = false
				}
			}
			return
		}
		s.endTransactionStatement(tokens, false)
		return

	case "RESET":
		if len(tokens) >= 2 && tokens[1].Kind == TokWord {
			target := tokens[1].Upper
			if target == "LOCK_TIMEOUT" || target == "ALL" {
				s.HasLocalLockTimeout = false
				s.LocalLockTimeout = 0
				s.HasSessionLockTimeout = false
				s.SessionLockTimeout = 0
			}
		}
		return

	case "SET":
		s.applySetLockTimeout(tokens)
		return

	case "SELECT":
		s.applySetConfig(tokens)
		return
	}
}

// endTransactionStatement ends the block and, for COMMIT/ROLLBACK AND CHAIN,
// opens a new one straight away.
func (s *SessionState) endTransactionStatement(tokens []Token, committed bool) {
	if s.implicit && !s.InTransaction {
		// COMMIT or ROLLBACK closes the implicit block (PostgreSQL warns that
		// there is no transaction in progress); the statements after it run in
		// a new implicit block. AND CHAIN is an error here.
		if !committed {
			s.restoreLockTimeout(s.implicitStart)
		}
		s.ResetLocal()
		s.implicitStart = s.captureLockTimeout()
		return
	}
	chain := false
	for i := 1; i+1 < len(tokens); i++ {
		if isWord(tokens[i], "AND") && isWord(tokens[i+1], "CHAIN") {
			chain = true
		}
	}
	s.EndTransaction(committed)
	if chain {
		s.beginTransaction()
	}
}

func (s *SessionState) applySetLockTimeout(tokens []Token) {
	// Syntax: SET [SESSION | LOCAL] lock_timeout { TO | = } { value | DEFAULT }
	i := 1
	isLocal := false
	if i < len(tokens) && tokens[i].Kind == TokWord {
		if tokens[i].Upper == "LOCAL" {
			isLocal = true
			i++
		} else if tokens[i].Upper == "SESSION" {
			i++
		}
	}
	if i >= len(tokens) {
		return
	}
	param := tokens[i]
	if (param.Kind != TokWord && param.Kind != TokIdent) || !strings.EqualFold(param.Raw, "lock_timeout") {
		return
	}
	i++
	if i >= len(tokens) {
		return
	}
	if (tokens[i].Kind == TokOp && tokens[i].Raw == "=") || (tokens[i].Kind == TokWord && tokens[i].Upper == "TO") {
		i++
	} else {
		return
	}
	if i >= len(tokens) {
		return
	}

	valTok := tokens[i]
	var dur time.Duration
	var ok bool
	if valTok.Kind == TokWord && valTok.Upper == "DEFAULT" {
		dur, ok = 0, true
	} else if valTok.Kind == TokString || valTok.Kind == TokNumber {
		dur, ok = ParsePGDuration(valTok.Raw)
	}
	if !ok {
		return
	}

	if isLocal {
		s.HasLocalLockTimeout = true
		s.LocalLockTimeout = dur
	} else {
		s.HasSessionLockTimeout = true
		s.SessionLockTimeout = dur
		// SET SESSION overrides any active local override in the current statement stream.
		s.HasLocalLockTimeout = false
		s.LocalLockTimeout = 0
	}
}

func (s *SessionState) applySetConfig(tokens []Token) {
	// Look for SELECT [pg_catalog.]set_config('lock_timeout', '<val>', <is_local>)
	for i := 1; i+6 < len(tokens); i++ {
		if tokens[i].Kind == TokWord && tokens[i].Upper == "SET_CONFIG" && tokens[i+1].Kind == TokLParen {
			arg1 := tokens[i+2]
			if arg1.Kind != TokString || !strings.EqualFold(arg1.Raw, "lock_timeout") {
				continue
			}
			if tokens[i+3].Kind != TokComma {
				continue
			}
			arg2 := tokens[i+4]
			if arg2.Kind != TokString && arg2.Kind != TokNumber {
				continue
			}
			dur, ok := ParsePGDuration(arg2.Raw)
			if !ok {
				continue
			}
			isLocal := false
			if i+6 < len(tokens) && tokens[i+5].Kind == TokComma {
				arg3 := tokens[i+6]
				v := strings.ToLower(arg3.Raw)
				if v == "true" || v == "t" || v == "1" || v == "on" {
					isLocal = true
				}
			}
			if isLocal {
				s.HasLocalLockTimeout = true
				s.LocalLockTimeout = dur
			} else {
				s.HasSessionLockTimeout = true
				s.SessionLockTimeout = dur
				s.HasLocalLockTimeout = false
				s.LocalLockTimeout = 0
			}
			return
		}
	}
}
