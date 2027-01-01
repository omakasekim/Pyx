package gatekeeper

import (
	"strconv"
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

	// HasDefaultLockTimeout and DefaultLockTimeout hold a lock_timeout given in
	// the startup packet: what RESET, SET ... TO DEFAULT and DISCARD ALL return to.
	HasDefaultLockTimeout bool
	DefaultLockTimeout    time.Duration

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
	// multi is set while a simple query of more than one statement runs: what
	// follows the COMMIT or ROLLBACK of a block in it is an implicit block again.
	multi bool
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
	if s.HasDefaultLockTimeout {
		return s.DefaultLockTimeout, true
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
	if s == nil {
		return
	}
	s.multi = n > 1
	s.openImplicit()
}

// openImplicit starts an implicit block for the next statement of a
// multi-statement message, unless a block is open.
func (s *SessionState) openImplicit() {
	if !s.multi || s.implicit || s.InTransaction {
		return
	}
	s.implicit = true
	s.implicitStart = s.captureLockTimeout()
}

// EndMessage ends a simple-query message. Outside an explicit block the
// statements have been committed, which ends any SET LOCAL.
func (s *SessionState) EndMessage() {
	if s == nil {
		return
	}
	s.implicit = false
	s.multi = false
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
	if s.HasDefaultLockTimeout != o.HasDefaultLockTimeout || s.DefaultLockTimeout != o.DefaultLockTimeout ||
		s.InTransaction != o.InTransaction || s.TxFailed != o.TxFailed ||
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
	s.openImplicit()
	first := tokens[0]
	if first.Kind == TokLParen {
		s.applySetConfig(tokens) // a parenthesized query
		return
	}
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
		if len(tokens) >= 2 && (isName(tokens[1], "lock_timeout") || isWord(tokens[1], "ALL")) {
			s.restoreLockTimeout(lockTimeoutState{})
		}
		return

	case "DISCARD":
		// Connection pools send DISCARD ALL, which includes RESET ALL.
		if len(tokens) >= 2 && isWord(tokens[1], "ALL") {
			s.restoreLockTimeout(lockTimeoutState{})
			// PostgreSQL commits it at once, so a later error in the same
			// pipeline does not bring the old settings back.
			s.implicitStart = s.captureLockTimeout()
		}
		return

	case "SET":
		s.applySetLockTimeout(tokens)
		return

	case "SELECT", "WITH", "VALUES", "INSERT", "UPDATE", "DELETE", "MERGE":
		s.applySetConfig(tokens)
		return

	case "COPY":
		s.applySetConfig(tokens)
		return

	case "CREATE":
		s.applySetConfig(createTableQuery(tokens))
		return

	case "EXPLAIN":
		if inner, executes := unwrapExecutedStatement(tokens); executes {
			s.ApplyTokens(inner)
		}
		return

	case "PREPARE":
		// PREPARE TRANSACTION ends the block like COMMIT.
		if len(tokens) >= 2 && isWord(tokens[1], "TRANSACTION") {
			s.endTransactionStatement(tokens, !s.TxFailed)
		}
		return

	case "DO":
		start := s.captureLockTimeout()
		for _, st := range doStatements(tokens, 0) {
			s.applyDoStatement(st.Tokens, &start)
		}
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
	if !isName(tokens[i], "lock_timeout") {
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
		dur, ok = s.DefaultLockTimeout, true
	} else if valTok.Kind == TokString || valTok.Kind == TokNumber {
		dur, ok = parseTimeoutToken(valTok)
	}
	if !ok {
		// A value Pyx cannot read might be anything: assume no timeout. If the
		// server rejects it, the error undoes this.
		dur = 0
	}
	s.setLockTimeout(dur, isLocal)
}

// parseTimeoutToken reads a lock_timeout value. An SQL number may be written in
// hex, octal or binary and have its digits grouped with underscores.
func parseTimeoutToken(t Token) (time.Duration, bool) {
	if t.Kind == TokNumber {
		if n, err := strconv.ParseInt(t.Raw, 0, 32); err == nil && len(t.Raw) > 1 && t.Raw[0] == '0' && !isASCIIDigit(t.Raw[1]) {
			return time.Duration(n) * time.Millisecond, true
		}
		return ParsePGDuration(strings.ReplaceAll(t.Raw, "_", ""))
	}
	return ParsePGDuration(t.Raw)
}

func (s *SessionState) setLockTimeout(dur time.Duration, isLocal bool) {
	if isLocal {
		s.HasLocalLockTimeout = true
		s.LocalLockTimeout = dur
		return
	}
	s.HasSessionLockTimeout = true
	s.SessionLockTimeout = dur
	// SET SESSION overrides any active local override in the current statement stream.
	s.HasLocalLockTimeout = false
	s.LocalLockTimeout = 0
}

// isName reports whether t names the parameter or function lower, quoted or not.
func isName(t Token, lower string) bool {
	return (t.Kind == TokWord || t.Kind == TokIdent) && strings.EqualFold(t.Raw, lower)
}

// applySetConfig follows every set_config('lock_timeout', value, is_local) call
// in a statement. A value that is not a literal (a parameter or an expression)
// is unknown to Pyx, which then assumes no timeout.
func (s *SessionState) applySetConfig(tokens []Token) {
	for i := 1; i+1 < len(tokens); i++ {
		if !isName(tokens[i], "set_config") || tokens[i+1].Kind != TokLParen {
			continue
		}
		end := skipBalancedParens(tokens, i+1)
		if end-1 < i+2 {
			continue
		}
		args := splitTopLevelComma(tokens[i+2 : end-1])
		if len(args) != 3 || args[0][0].Kind != TokString || !strings.EqualFold(args[0][0].Raw, "lock_timeout") {
			continue
		}
		dur, ok := time.Duration(0), false
		if v := args[1]; isLiteral(v) {
			dur, ok = parseTimeoutToken(v[0])
		}
		if !ok {
			dur = 0
		}
		isLocal := false
		if v := args[2]; isLiteral(v) || len(v) == 1 && v[0].Kind == TokWord {
			switch strings.ToLower(v[0].Raw) {
			case "true", "t", "1", "on", "yes", "y":
				isLocal = true
			}
		} else {
			// Unknown scope: take the shorter one for a timeout, the longer one for none.
			isLocal = dur > 0
		}
		s.setLockTimeout(dur, isLocal)
	}
}

// isLiteral reports whether v is one string or number, with an optional cast.
func isLiteral(v []Token) bool {
	if len(v) == 0 || (v[0].Kind != TokString && v[0].Kind != TokNumber) {
		return false
	}
	return len(v) == 1 || (v[1].Kind == TokOp && v[1].Raw == "::")
}

// ApplyStartupOptions takes a lock_timeout given at connection time, either as
// a startup parameter or in options ("-c lock_timeout=2s"). As in PostgreSQL,
// the parameter wins over options.
func (s *SessionState) ApplyStartupOptions(params map[string]string) {
	set := func(name, value string) {
		if !strings.EqualFold(strings.ReplaceAll(name, "-", "_"), "lock_timeout") {
			return
		}
		// The server refuses the login if the value is invalid.
		s.DefaultLockTimeout, s.HasDefaultLockTimeout = ParsePGDuration(value)
	}
	args := splitOptions(params["options"])
	for i := 0; i < len(args); i++ {
		opt := ""
		switch {
		case args[i] == "-c" && i+1 < len(args):
			i++
			opt = args[i]
		case strings.HasPrefix(args[i], "--"):
			opt = args[i][2:]
		case strings.HasPrefix(args[i], "-c"):
			opt = args[i][2:]
		}
		if name, value, ok := strings.Cut(opt, "="); ok {
			set(name, value)
		}
	}
	for name, value := range params {
		set(name, value)
	}
}

// splitOptions splits on unescaped whitespace; a backslash keeps the next byte.
func splitOptions(s string) []string {
	var out []string
	var sb strings.Builder
	in := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ' || (c >= '\t' && c <= '\r'):
			if in {
				out = append(out, sb.String())
				sb.Reset()
				in = false
			}
			continue
		case c == '\\' && i+1 < len(s):
			i++
			c = s[i]
		}
		in = true
		sb.WriteByte(c)
	}
	if in {
		out = append(out, sb.String())
	}
	return out
}
