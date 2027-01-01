package gatekeeper

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Severity string

const (
	SeverityNotice   Severity = "NOTICE"
	SeverityWarning  Severity = "WARNING"
	SeverityHigh     Severity = "ERROR"
	SeverityCritical Severity = "PANIC"
)

func severityRank(s Severity) int {
	switch Severity(strings.ToUpper(string(s))) {
	case SeverityNotice:
		return 1
	case SeverityWarning:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	default:
		return 3
	}
}

type HazardType string

const (
	HazardTableLockDDL         HazardType = "TABLE_LOCK_DDL"
	HazardNonConcurrentIndex   HazardType = "NON_CONCURRENT_INDEX"
	HazardUnqualifiedMutation  HazardType = "UNQUALIFIED_BULK_MUTATION"
	HazardVacuumFull           HazardType = "VACUUM_FULL"
	HazardNonConcurrentDrop    HazardType = "NON_CONCURRENT_DROP_INDEX"
	HazardTableRewriteDDL      HazardType = "TABLE_REWRITE_DDL"
	HazardDropDatabaseOrSchema HazardType = "DROP_DATABASE_OR_SCHEMA"
	HazardLockTimeoutDisabled  HazardType = "LOCK_TIMEOUT_DISABLED"
	HazardLockTimeoutExceeded  HazardType = "LOCK_TIMEOUT_EXCEEDED"
	HazardCopyProgram          HazardType = "COPY_PROGRAM"
	HazardCopyServerFile       HazardType = "COPY_SERVER_FILE"
	// HazardFunctionCallDenied is a wire-protocol FunctionCall ('F') message
	// for a function outside the FunctionCall allowlist. It is refused in
	// every mode.
	HazardFunctionCallDenied HazardType = "FUNCTION_CALL_DENIED"
)

// CopyAction is the policy for one kind of server-side COPY.
type CopyAction string

const (
	// CopyDeny reports a PANIC hazard, which strict mode blocks at every block_severity.
	CopyDeny CopyAction = "deny"
	// CopyWarn reports a WARNING hazard, which strict mode blocks only when
	// block_severity is WARNING or NOTICE.
	CopyWarn CopyAction = "warn"
	// CopyAllow reports nothing.
	CopyAllow CopyAction = "allow"
)

// Hazard describes an intercepted database anti-pattern.
type Hazard struct {
	Type           HazardType `json:"type"`
	Severity       Severity   `json:"severity"`
	SQLState       string     `json:"sqlstate"` // PostgreSQL standard 5-character SQLSTATE
	Message        string     `json:"message"`
	Detail         string     `json:"detail"`
	Remediation    string     `json:"remediation,omitempty"`
	Table          string     `json:"table,omitempty"`
	StatementIndex int        `json:"statement_index,omitempty"`
	Line           int        `json:"line,omitempty"`
}

// WireSeverity is the severity of the ErrorResponse that refuses a statement.
// The protocol allows only ERROR, FATAL and PANIC there; FATAL and PANIC would
// make clients drop the connection.
func (h Hazard) WireSeverity() string {
	return "ERROR"
}

// Policy defines configurable SQL enforcement behavior for Gatekeeper.
type Policy struct {
	StrictMode        bool         `json:"strict_mode"`
	BlockSeverity     Severity     `json:"block_severity,omitempty"`
	MaxLockTimeout    string       `json:"max_lock_timeout,omitempty"`
	DisabledRules     []HazardType `json:"disabled_rules,omitempty"`
	AllowlistedTables []string     `json:"allowlisted_tables,omitempty"`
	// CopyProgram covers COPY ... FROM/TO PROGRAM, which runs a shell command
	// on the database server. Empty means deny.
	CopyProgram CopyAction `json:"copy_program,omitempty"`
	// CopyServerFile covers COPY ... FROM/TO 'file', which reads or writes a
	// file on the database server. Empty means warn.
	CopyServerFile CopyAction `json:"copy_server_file,omitempty"`
	// AllowFunctionCalls names functions, besides the large-object ones, that
	// clients may call with the wire-protocol FunctionCall message: "schema.name",
	// or a bare "name" for a function of that name in any schema.
	AllowFunctionCalls []string `json:"allow_function_calls,omitempty"`
}

// functionNameRE matches "name" or "schema.name" made of unquoted identifiers.
var functionNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*)?$`)

// DefaultPolicy returns the standard production policy for strict or audit mode.
func DefaultPolicy(strict bool) Policy {
	return Policy{
		StrictMode:    strict,
		BlockSeverity: SeverityHigh,
	}
}

// LoadPolicyFile reads and validates a JSON Policy configuration file from disk.
func LoadPolicyFile(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy file: %w", err)
	}
	p := DefaultPolicy(true)
	// A misspelled key must not silently leave a rule at its default.
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("parse policy JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Policy{}, errors.New("parse policy JSON: unexpected data after the policy object")
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// Validate checks Policy fields for consistency and valid timeout syntax.
func (p Policy) Validate() error {
	if p.BlockSeverity != "" {
		switch Severity(strings.ToUpper(string(p.BlockSeverity))) {
		case SeverityNotice, SeverityWarning, SeverityHigh, SeverityCritical:
		default:
			return fmt.Errorf("invalid block_severity %q", p.BlockSeverity)
		}
	}
	for name, a := range map[string]CopyAction{"copy_program": p.CopyProgram, "copy_server_file": p.CopyServerFile} {
		switch CopyAction(strings.ToLower(string(a))) {
		case "", CopyDeny, CopyWarn, CopyAllow:
		default:
			return fmt.Errorf("invalid %s %q: must be \"deny\", \"warn\" or \"allow\"", name, a)
		}
	}
	for _, r := range p.DisabledRules {
		switch r {
		case HazardTableLockDDL, HazardNonConcurrentIndex, HazardUnqualifiedMutation, HazardVacuumFull,
			HazardNonConcurrentDrop, HazardTableRewriteDDL, HazardDropDatabaseOrSchema, HazardLockTimeoutDisabled,
			HazardLockTimeoutExceeded, HazardCopyProgram, HazardCopyServerFile:
		default:
			return fmt.Errorf("unknown rule %q in disabled_rules", r)
		}
	}
	for _, fn := range p.AllowFunctionCalls {
		if !functionNameRE.MatchString(fn) {
			return fmt.Errorf("invalid allow_function_calls entry %q: must be \"name\" or \"schema.name\" of unquoted identifiers", fn)
		}
	}
	if p.MaxLockTimeout != "" {
		d, ok := ParsePGDuration(p.MaxLockTimeout)
		if !ok || d <= 0 {
			return fmt.Errorf("invalid max_lock_timeout %q: must be a positive PostgreSQL duration (e.g. '5s', '500ms')", p.MaxLockTimeout)
		}
	}
	return nil
}

// InspectReport provides a structured summary suitable for CLI or JSON output.
type InspectReport struct {
	Clean          bool     `json:"clean"`
	Blocked        bool     `json:"blocked"`
	Mode           string   `json:"mode"`
	Source         string   `json:"source,omitempty"`
	StatementCount int      `json:"statement_count"`
	HazardCount    int      `json:"hazard_count"`
	Hazards        []Hazard `json:"hazards"`
}

// Gatekeeper inspects PostgreSQL SQL statements against configured safety rules.
type Gatekeeper struct {
	modeStrict        bool
	policy            Policy
	blockRank         int
	maxLockTimeout    time.Duration
	disabledRules     map[HazardType]struct{}
	allowlistedTables map[string]struct{}
	copyProgram       CopyAction
	copyServerFile    CopyAction
}

// New creates a Gatekeeper using the default policy for strict or audit mode.
func New(strict bool) *Gatekeeper {
	return NewWithPolicy(DefaultPolicy(strict))
}

// NewWithPolicy constructs a Gatekeeper with explicit policy configuration.
func NewWithPolicy(p Policy) *Gatekeeper {
	if p.BlockSeverity == "" {
		p.BlockSeverity = SeverityHigh
	}
	disabled := make(map[HazardType]struct{}, len(p.DisabledRules))
	for _, r := range p.DisabledRules {
		disabled[r] = struct{}{}
	}
	allowed := make(map[string]struct{}, len(p.AllowlistedTables))
	for _, tbl := range p.AllowlistedTables {
		norm := strings.ToLower(strings.TrimSpace(tbl))
		if norm != "" {
			allowed[norm] = struct{}{}
		}
	}
	var maxLT time.Duration
	if p.MaxLockTimeout != "" {
		if d, ok := ParsePGDuration(p.MaxLockTimeout); ok && d > 0 {
			maxLT = d
		}
	}
	return &Gatekeeper{
		modeStrict:        p.StrictMode,
		policy:            p,
		blockRank:         severityRank(p.BlockSeverity),
		maxLockTimeout:    maxLT,
		disabledRules:     disabled,
		allowlistedTables: allowed,
		copyProgram:       defaultCopyAction(p.CopyProgram, CopyDeny),
		copyServerFile:    defaultCopyAction(p.CopyServerFile, CopyWarn),
	}
}

func defaultCopyAction(a, def CopyAction) CopyAction {
	switch CopyAction(strings.ToLower(string(a))) {
	case CopyDeny:
		return CopyDeny
	case CopyWarn:
		return CopyWarn
	case CopyAllow:
		return CopyAllow
	}
	return def
}

// Policy returns a copy of the active gatekeeper policy.
func (g *Gatekeeper) Policy() Policy {
	return g.policy
}

// Inspect evaluates a raw SQL string in a fresh stateless session and returns all detected hazards.
func (g *Gatekeeper) Inspect(sql string) []Hazard {
	return g.InspectWithSession(sql, nil)
}

// InspectWithSession evaluates sql against an existing connection SessionState without
// mutating the caller's SessionState (callers should call session.ApplySQL only when
// the query is allowed and forwarded to PostgreSQL).
func (g *Gatekeeper) InspectWithSession(sql string, session *SessionState) []Hazard {
	stmts := LexStatements(sql)
	if len(stmts) == 0 {
		return nil
	}

	working := session.Clone()
	working.BeginMessage(len(stmts))
	var hazards []Hazard
	for _, stmt := range stmts {
		hazards = append(hazards, g.inspectStatement(stmt, working)...)
	}
	return hazards
}

// BuildReport evaluates sql, which may be a psql script, and returns a
// structured InspectReport.
func (g *Gatekeeper) BuildReport(sql, source string) InspectReport {
	stmts := LexStatements(withoutCopyData(sql))
	working := NewSessionState()
	working.BeginMessage(len(stmts))
	hazards := make([]Hazard, 0)
	for _, stmt := range stmts {
		hazards = append(hazards, g.inspectStatement(stmt, working)...)
	}
	blocked, _ := g.ShouldBlock(hazards)
	mode := "audit"
	if g.modeStrict {
		mode = "strict"
	}
	return InspectReport{
		Clean:          len(hazards) == 0,
		Blocked:        blocked,
		Mode:           mode,
		Source:         source,
		StatementCount: len(stmts),
		HazardCount:    len(hazards),
		Hazards:        hazards,
	}
}

// FormatReportJSON encodes an InspectReport as indented JSON.
func FormatReportJSON(report InspectReport) ([]byte, error) {
	if report.Hazards == nil {
		report.Hazards = []Hazard{}
	}
	return json.MarshalIndent(report, "", "  ")
}

// ShouldBlock determines if the detected hazards should cause an immediate wire-level rejection.
func (g *Gatekeeper) ShouldBlock(hazards []Hazard) (bool, Hazard) {
	if !g.modeStrict || len(hazards) == 0 {
		return false, Hazard{}
	}
	var worst Hazard
	found := false
	for _, h := range hazards {
		if severityRank(h.Severity) >= g.blockRank {
			if !found || severityRank(h.Severity) > severityRank(worst.Severity) {
				worst = h
				found = true
			}
		}
	}
	return found, worst
}

// FormatHazards outputs a human-readable diagnosis of hazards.
func FormatHazards(hazards []Hazard) string {
	if len(hazards) == 0 {
		return "clean: no database wire hazards detected"
	}
	var sb strings.Builder
	for i, h := range hazards {
		loc := ""
		if h.Line > 0 {
			loc = fmt.Sprintf(" [line %d, stmt %d]", h.Line, h.StatementIndex)
		}
		sb.WriteString(fmt.Sprintf("[%d] %s%s (Severity: %s, SQLState: %s): %s\n    Detail: %s\n",
			i+1, h.Type, loc, h.Severity, h.SQLState, h.Message, h.Detail))
		if h.Remediation != "" {
			sb.WriteString(fmt.Sprintf("    Remediation: %s\n", h.Remediation))
		}
	}
	return sb.String()
}

func (g *Gatekeeper) isRuleDisabled(t HazardType) bool {
	_, ok := g.disabledRules[t]
	return ok
}

func (g *Gatekeeper) isTableAllowlisted(table string) bool {
	if table == "" || len(g.allowlistedTables) == 0 {
		return false
	}
	norm := strings.ToLower(table)
	if _, ok := g.allowlistedTables[norm]; ok {
		return true
	}
	if dot := strings.LastIndexByte(norm, '.'); dot >= 0 && dot+1 < len(norm) {
		if _, ok := g.allowlistedTables[norm[dot+1:]]; ok {
			return true
		}
	}
	return false
}

func (g *Gatekeeper) allTablesAllowlisted(tables []string) bool {
	if len(tables) == 0 || len(g.allowlistedTables) == 0 {
		return false
	}
	for _, tbl := range tables {
		if !g.isTableAllowlisted(tbl) {
			return false
		}
	}
	return true
}

func (g *Gatekeeper) addHazard(out *[]Hazard, h Hazard, stmt Statement) {
	if g.isRuleDisabled(h.Type) {
		return
	}
	h.StatementIndex = stmt.Index
	h.Line = stmt.Line
	*out = append(*out, h)
}

func (g *Gatekeeper) inspectStatement(stmt Statement, session *SessionState) []Hazard {
	tokens := stmt.Tokens
	if len(tokens) == 0 {
		return nil
	}

	var hazards []Hazard

	if isWord(tokens[0], "DO") {
		return g.inspectDo(stmt, session)
	}

	// Apply state transitions first (BEGIN, COMMIT, ROLLBACK, SET lock_timeout, RESET, set_config).
	before := *session
	session.ApplyTokens(tokens)
	g.checkTimeoutChange(&before, session, stmt, &hazards)
	g.inspectExecuted(tokens, stmt, session, &hazards)
	return hazards
}

// checkTimeoutChange reports a statement that raised lock_timeout over the policy maximum.
func (g *Gatekeeper) checkTimeoutChange(before, after *SessionState, stmt Statement, out *[]Hazard) {
	prevTimeout, prevConfigured := before.EffectiveLockTimeout()
	curTimeout, curConfigured := after.EffectiveLockTimeout()
	if g.maxLockTimeout > 0 && curConfigured && curTimeout > g.maxLockTimeout &&
		(!prevConfigured || curTimeout != prevTimeout) {
		g.addHazard(out, Hazard{
			Type:        HazardLockTimeoutExceeded,
			Severity:    SeverityHigh,
			SQLState:    "55P03",
			Message:     fmt.Sprintf("Pyx Gatekeeper: lock_timeout (%s) exceeds policy maximum (%s)", curTimeout, g.maxLockTimeout),
			Detail:      fmt.Sprintf("Configured lock_timeout of %s exceeds the enforced safety ceiling of %s.", curTimeout, g.maxLockTimeout),
			Remediation: fmt.Sprintf("Set lock_timeout <= %s (e.g. SET LOCAL lock_timeout = '%s';).", g.maxLockTimeout, g.maxLockTimeout),
		}, stmt)
	}
}

// inspectExecuted applies every statement rule to tokens.
func (g *Gatekeeper) inspectExecuted(tokens []Token, stmt Statement, session *SessionState, hazards *[]Hazard) {
	// Unwrap EXPLAIN ANALYZE and PREPARE ... AS, whose wrapped statement is executed
	// (immediately or by a later EXECUTE) and must be inspected like a bare statement.
	mainTokens, executes := unwrapExecutedStatement(tokens)
	if !executes || len(mainTokens) == 0 {
		return
	}

	// Unwrap leading WITH [RECURSIVE] CTEs while also inspecting writable CTE bodies.
	// A parenthesized query runs like a bare one, its writable CTEs included.
	mainTokens = stripOuterParens(mainTokens)
	if len(mainTokens) > 0 && isWord(mainTokens[0], "WITH") {
		rest, cteBodies := splitLeadingCTEs(mainTokens)
		for _, body := range cteBodies {
			g.inspectCTEBody(body, stmt, hazards, 0)
		}
		if len(rest) == 0 {
			return
		}
		mainTokens = rest
	}

	if len(mainTokens) == 0 || mainTokens[0].Kind != TokWord {
		return
	}

	switch mainTokens[0].Upper {
	case "ALTER":
		g.inspectAlter(mainTokens, stmt, session, hazards)
	case "DROP":
		g.inspectDrop(mainTokens, stmt, session, hazards)
	case "TRUNCATE":
		g.inspectTruncate(mainTokens, stmt, session, hazards)
	case "LOCK":
		g.inspectLockTable(mainTokens, stmt, session, hazards)
	case "CLUSTER":
		g.inspectCluster(mainTokens, stmt, session, hazards)
	case "REINDEX":
		g.inspectReindex(mainTokens, stmt, session, hazards)
	case "CREATE":
		g.inspectCTEBody(createTableQuery(mainTokens), stmt, hazards, 0)
		g.inspectCreate(mainTokens, stmt, hazards)
	case "VACUUM":
		g.inspectVacuum(mainTokens, stmt, hazards)
	case "UPDATE", "DELETE", "MERGE":
		g.inspectMutation(mainTokens, stmt, hazards)
	case "COPY":
		g.inspectCopy(mainTokens, stmt, hazards)
	}

}

// unwrapExecutedStatement strips EXPLAIN and PREPARE prefixes and returns the statement
// PostgreSQL will execute, if any. EXPLAIN ANALYZE runs its statement; plain EXPLAIN only
// plans it, so executes is false. PREPARE name [(types)] AS stmt stores stmt for EXECUTE.
// Any other statement is returned unchanged with executes set to true.
func unwrapExecutedStatement(tokens []Token) (inner []Token, executes bool) {
	for len(tokens) > 0 {
		switch {
		case isWord(tokens[0], "EXPLAIN"):
			i := 1
			analyze := false
			if i < len(tokens) && tokens[i].Kind == TokLParen {
				end := skipBalancedParens(tokens, i)
				if end-1 > i+1 {
					opts := tokens[i+1 : end-1]
					analyze = optionEnabled(opts, "ANALYZE") || optionEnabled(opts, "ANALYSE")
				}
				i = end
			} else {
				for i < len(tokens) && (isWord(tokens[i], "ANALYZE") || isWord(tokens[i], "ANALYSE") || isWord(tokens[i], "VERBOSE")) {
					if !isWord(tokens[i], "VERBOSE") {
						analyze = true
					}
					i++
				}
			}
			if !analyze {
				return nil, false
			}
			tokens = tokens[i:]

		case isWord(tokens[0], "PREPARE"):
			asIdx := findTopLevelWord(tokens, 1, "AS")
			if asIdx < 0 {
				return nil, false
			}
			tokens = tokens[asIdx+1:]

		default:
			return tokens, true
		}
	}
	return nil, false
}

func (g *Gatekeeper) checkLockTimeout(session *SessionState, opName, table string, stmt Statement, out *[]Hazard) {
	dur, configured := session.EffectiveLockTimeout()
	if !configured {
		g.addHazard(out, Hazard{
			Type:        HazardTableLockDDL,
			Severity:    SeverityHigh,
			SQLState:    "55P03",
			Message:     "Pyx Gatekeeper: Table-locking DDL operation detected without lock_timeout",
			Detail:      fmt.Sprintf("%s acquires heavy table locks and must be preceded by 'SET LOCAL lock_timeout' to prevent connection queue starvation.", opName),
			Remediation: "Prepend SET LOCAL lock_timeout = '2s'; before executing locking DDL.",
			Table:       table,
		}, stmt)
		return
	}
	if dur <= 0 {
		g.addHazard(out, Hazard{
			Type:        HazardLockTimeoutDisabled,
			Severity:    SeverityHigh,
			SQLState:    "55P03",
			Message:     "Pyx Gatekeeper: Table-locking DDL executed with lock_timeout disabled (0)",
			Detail:      fmt.Sprintf("%s executed while lock_timeout is set to 0/DEFAULT, allowing unbounded lock wait queues.", opName),
			Remediation: "Configure a positive bounded timeout such as SET LOCAL lock_timeout = '2s';.",
			Table:       table,
		}, stmt)
		return
	}
	if g.maxLockTimeout > 0 && dur > g.maxLockTimeout {
		g.addHazard(out, Hazard{
			Type:        HazardLockTimeoutExceeded,
			Severity:    SeverityHigh,
			SQLState:    "55P03",
			Message:     fmt.Sprintf("Pyx Gatekeeper: Table-locking DDL lock_timeout (%s) exceeds policy limit (%s)", dur, g.maxLockTimeout),
			Detail:      fmt.Sprintf("%s uses lock_timeout=%s which exceeds configured policy limit of %s.", opName, dur, g.maxLockTimeout),
			Remediation: fmt.Sprintf("Reduce lock_timeout to <= %s.", g.maxLockTimeout),
			Table:       table,
		}, stmt)
	}
}

func (g *Gatekeeper) inspectAlter(tokens []Token, stmt Statement, session *SessionState, out *[]Hazard) {
	if len(tokens) < 2 || tokens[1].Kind != TokWord || tokens[1].Upper != "TABLE" {
		return
	}
	i := 2
	// Optional IF EXISTS
	if i+1 < len(tokens) && isWord(tokens[i], "IF") && isWord(tokens[i+1], "EXISTS") {
		i += 2
	}
	tbl, nextIdx := parseRelation(tokens, i)
	if g.isTableAllowlisted(tbl) {
		return
	}

	g.checkLockTimeout(session, "ALTER TABLE", tbl, stmt, out)

	// Inspect ALTER TABLE actions for full table rewrites under ACCESS EXCLUSIVE lock.
	if nextIdx < len(tokens) {
		g.inspectAlterTableRewrites(tokens[nextIdx:], tbl, stmt, out)
	}
}

var volatileFunctions = map[string]struct{}{
	"RANDOM":             {},
	"CLOCK_TIMESTAMP":    {},
	"TIMEOFDAY":          {},
	"GEN_RANDOM_UUID":    {},
	"UUID_GENERATE_V1":   {},
	"UUID_GENERATE_V1MC": {},
	"UUID_GENERATE_V4":   {},
	"UUIDV4":             {},
	"UUIDV7":             {},
	"NEXTVAL":            {},
	"TXID_CURRENT":       {},
	"PG_CURRENT_XACT_ID": {},
}

func (g *Gatekeeper) inspectAlterTableRewrites(actions []Token, table string, stmt Statement, out *[]Hazard) {
	// Split top-level comma-separated ALTER TABLE subcommands.
	subcommands := splitTopLevelComma(actions)
	emitted := false
	for _, sub := range subcommands {
		if emitted || len(sub) < 2 {
			continue
		}
		// 1. ALTER [COLUMN] <col> [SET DATA] TYPE ...
		if isWord(sub[0], "ALTER") {
			j := 1
			if j < len(sub) && isWord(sub[j], "COLUMN") {
				j++
			}
			// Skip column identifier
			if j < len(sub) && (sub[j].Kind == TokWord || sub[j].Kind == TokIdent) {
				j++
			}
			isTypeChange := false
			if j < len(sub) && isWord(sub[j], "TYPE") {
				isTypeChange = true
			} else if j+2 < len(sub) && isWord(sub[j], "SET") && isWord(sub[j+1], "DATA") && isWord(sub[j+2], "TYPE") {
				isTypeChange = true
			}
			if isTypeChange {
				g.addHazard(out, Hazard{
					Type:        HazardTableRewriteDDL,
					Severity:    SeverityHigh,
					SQLState:    "55P03",
					Message:     "Pyx Gatekeeper: Full table rewrite DDL (ALTER COLUMN TYPE) detected",
					Detail:      "Changing a column data type via ALTER TABLE ... ALTER COLUMN TYPE triggers an ACCESS EXCLUSIVE table rewrite, blocking all reads and writes until completion.",
					Remediation: "Use expand-and-contract migration: add a new column, backfill in batches, swap references, and drop the old column.",
					Table:       table,
				}, stmt)
				emitted = true
				continue
			}
		}

		// 2. ADD [COLUMN] [IF NOT EXISTS] <col> <type> ... DEFAULT <volatile_fn(...)>
		if isWord(sub[0], "ADD") {
			j := 1
			// Skip table constraints (ADD CONSTRAINT, ADD PRIMARY KEY, ADD UNIQUE, ADD FOREIGN KEY, ADD CHECK, ADD EXCLUDE)
			if j < len(sub) && (isWord(sub[j], "CONSTRAINT") || isWord(sub[j], "PRIMARY") ||
				isWord(sub[j], "UNIQUE") || isWord(sub[j], "FOREIGN") || isWord(sub[j], "CHECK") || isWord(sub[j], "EXCLUDE")) {
				continue
			}
			if kind := rewritingColumn(sub[j:]); kind != "" {
				g.addHazard(out, Hazard{
					Type:        HazardTableRewriteDDL,
					Severity:    SeverityHigh,
					SQLState:    "55P03",
					Message:     fmt.Sprintf("Pyx Gatekeeper: Full table rewrite DDL (ADD COLUMN %s) detected", kind),
					Detail:      fmt.Sprintf("ADD COLUMN with %s computes a value for every existing row, so PostgreSQL rewrites the table under an ACCESS EXCLUSIVE lock.", kind),
					Remediation: "Add a plain nullable column, backfill existing rows in batches, then attach the sequence or default.",
					Table:       table,
				}, stmt)
				emitted = true
				continue
			}
			// Scan for DEFAULT clause at parenDepth 0, then check expression for volatile function calls.
			depth := 0
			for k := j; k < len(sub); k++ {
				switch sub[k].Kind {
				case TokLParen:
					depth++
				case TokRParen:
					if depth > 0 {
						depth--
					}
				}
				if depth == 0 && isWord(sub[k], "DEFAULT") {
					if fn := findVolatileCall(sub[k+1:]); fn != "" {
						g.addHazard(out, Hazard{
							Type:        HazardTableRewriteDDL,
							Severity:    SeverityHigh,
							SQLState:    "55P03",
							Message:     fmt.Sprintf("Pyx Gatekeeper: Full table rewrite DDL (ADD COLUMN with volatile DEFAULT %s()) detected", fn),
							Detail:      fmt.Sprintf("ADD COLUMN with volatile default expression '%s()' forces PostgreSQL to rewrite every existing row under an ACCESS EXCLUSIVE lock.", fn),
							Remediation: "Add the column nullable without a volatile default, set the default for new rows, and backfill existing rows in batches.",
							Table:       table,
						}, stmt)
						emitted = true
					}
					break
				}
			}
		}
	}
}

// rewritingColumn names the reason an ADD COLUMN definition (after ADD) fills in
// every existing row: a serial type, an identity or a stored generated column.
func rewritingColumn(def []Token) string {
	i := 0
	if i < len(def) && isWord(def[i], "COLUMN") {
		i++
	}
	if i+2 < len(def) && isWord(def[i], "IF") && isWord(def[i+1], "NOT") && isWord(def[i+2], "EXISTS") {
		i += 3
	}
	if i+1 >= len(def) {
		return ""
	}
	switch def[i+1].Upper {
	case "SERIAL", "BIGSERIAL", "SMALLSERIAL", "SERIAL2", "SERIAL4", "SERIAL8":
		return "type " + strings.ToLower(def[i+1].Raw)
	}
	gen := findTopLevelWord(def, i+1, "GENERATED")
	if gen < 0 {
		return ""
	}
	if hasTopLevelWord(def[gen:], "IDENTITY") {
		return "GENERATED ... AS IDENTITY"
	}
	if hasTopLevelWord(def[gen:], "STORED") {
		return "GENERATED ... STORED"
	}
	return ""
}

func findVolatileCall(tokens []Token) string {
	depth := 0
	for i := 0; i < len(tokens); i++ {
		if depth == 0 && tokens[i].Kind == TokWord {
			switch tokens[i].Upper {
			case "NOT", "NULL", "CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "REFERENCES", "COLLATE", "GENERATED":
				return ""
			}
		}
		if tokens[i].Kind == TokLParen {
			depth++
			continue
		}
		if tokens[i].Kind == TokRParen {
			if depth > 0 {
				depth--
			}
			continue
		}
		if (tokens[i].Kind == TokWord || tokens[i].Kind == TokIdent) && i+1 < len(tokens) && tokens[i+1].Kind == TokLParen {
			if _, ok := volatileFunctions[tokens[i].Upper]; ok {
				return strings.ToLower(tokens[i].Raw)
			}
		}
	}
	return ""
}

func (g *Gatekeeper) inspectDrop(tokens []Token, stmt Statement, session *SessionState, out *[]Hazard) {
	if len(tokens) < 2 || tokens[1].Kind != TokWord {
		return
	}
	switch tokens[1].Upper {
	case "TABLE":
		i := 2
		if i+1 < len(tokens) && isWord(tokens[i], "IF") && isWord(tokens[i+1], "EXISTS") {
			i += 2
		}
		tables := parseTableList(tokens, i, map[string]bool{"CASCADE": true, "RESTRICT": true})
		if g.allTablesAllowlisted(tables) {
			return
		}
		primary := ""
		if len(tables) > 0 {
			primary = tables[0]
		}
		g.checkLockTimeout(session, "DROP TABLE", primary, stmt, out)

	case "INDEX":
		if !hasTopLevelWord(tokens[2:], "CONCURRENTLY") {
			g.addHazard(out, Hazard{
				Type:        HazardNonConcurrentDrop,
				Severity:    SeverityWarning,
				SQLState:    "54000",
				Message:     "Pyx Gatekeeper: Non-concurrent index drop detected",
				Detail:      "Dropping indexes without CONCURRENTLY acquires an ACCESS EXCLUSIVE lock on the index and table. Use DROP INDEX CONCURRENTLY.",
				Remediation: "Replace DROP INDEX with DROP INDEX CONCURRENTLY.",
			}, stmt)
		}

	case "DATABASE":
		g.addHazard(out, Hazard{
			Type:        HazardDropDatabaseOrSchema,
			Severity:    SeverityCritical,
			SQLState:    "42501",
			Message:     "Pyx Gatekeeper: Destructive DROP DATABASE operation prohibited",
			Detail:      "DROP DATABASE permanently destroys the entire database catalog and all contained data.",
			Remediation: "Execute database decommissioning through controlled administrative runbooks outside application proxy traffic.",
		}, stmt)

	case "SCHEMA":
		if hasTopLevelWord(tokens[2:], "CASCADE") {
			g.addHazard(out, Hazard{
				Type:        HazardDropDatabaseOrSchema,
				Severity:    SeverityCritical,
				SQLState:    "42501",
				Message:     "Pyx Gatekeeper: Destructive DROP SCHEMA ... CASCADE operation prohibited",
				Detail:      "DROP SCHEMA ... CASCADE recursively drops all tables, views, indexes, and functions within the schema.",
				Remediation: "Drop individual objects explicitly or use DROP SCHEMA RESTRICT on an empty schema.",
			}, stmt)
		}
	}
}

func (g *Gatekeeper) inspectTruncate(tokens []Token, stmt Statement, session *SessionState, out *[]Hazard) {
	i := 1
	if i < len(tokens) && isWord(tokens[i], "TABLE") {
		i++
	}
	tables := parseTableList(tokens, i, map[string]bool{
		"RESTART": true, "CONTINUE": true, "IDENTITY": true, "CASCADE": true, "RESTRICT": true,
	})
	if g.allTablesAllowlisted(tables) {
		return
	}
	primary := ""
	if len(tables) > 0 {
		primary = tables[0]
	}
	g.checkLockTimeout(session, "TRUNCATE", primary, stmt, out)
}

func (g *Gatekeeper) inspectLockTable(tokens []Token, stmt Statement, session *SessionState, out *[]Hazard) {
	// LOCK [TABLE] [ONLY] name [, ...] [IN lockmode MODE] [NOWAIT]
	if hasTopLevelWord(tokens[1:], "NOWAIT") {
		return
	}
	i := 1
	if i < len(tokens) && isWord(tokens[i], "TABLE") {
		i++
	}
	tables := parseTableList(tokens, i, map[string]bool{"IN": true, "NOWAIT": true})
	if g.allTablesAllowlisted(tables) {
		return
	}
	primary := ""
	if len(tables) > 0 {
		primary = tables[0]
	}
	g.checkLockTimeout(session, "LOCK TABLE", primary, stmt, out)
}

func (g *Gatekeeper) inspectCluster(tokens []Token, stmt Statement, session *SessionState, out *[]Hazard) {
	i := 1
	if i < len(tokens) && isWord(tokens[i], "VERBOSE") {
		i++
	}
	// Skip optional parenthesized options: CLUSTER (VERBOSE) table
	if i < len(tokens) && tokens[i].Kind == TokLParen {
		i = skipBalancedParens(tokens, i)
	}
	tbl := ""
	if i < len(tokens) && !isWord(tokens[i], "USING") {
		tbl, _ = parseTableName(tokens, i)
	}
	if g.isTableAllowlisted(tbl) {
		return
	}
	g.checkLockTimeout(session, "CLUSTER", tbl, stmt, out)
}

func (g *Gatekeeper) inspectReindex(tokens []Token, stmt Statement, session *SessionState, out *[]Hazard) {
	// REINDEX [ ( option [, ...] ) ] { INDEX | TABLE | SCHEMA | DATABASE | SYSTEM } [ CONCURRENTLY ] name
	if hasTopLevelWord(tokens[1:], "CONCURRENTLY") {
		return
	}
	if len(tokens) >= 2 && tokens[1].Kind == TokLParen {
		end := skipBalancedParens(tokens, 1)
		if end > 2 && optionEnabled(tokens[2:end-1], "CONCURRENTLY") {
			return
		}
	}
	g.checkLockTimeout(session, "REINDEX", "", stmt, out)
}

func (g *Gatekeeper) inspectCreate(tokens []Token, stmt Statement, out *[]Hazard) {
	i := 1
	if i < len(tokens) && isWord(tokens[i], "UNIQUE") {
		i++
	}
	if i >= len(tokens) || !isWord(tokens[i], "INDEX") {
		return
	}
	i++
	// Check for CONCURRENTLY before ON
	concurrent := false
	tbl := ""
	depth := 0
	for k := i; k < len(tokens); k++ {
		if tokens[k].Kind == TokLParen {
			depth++
			continue
		}
		if tokens[k].Kind == TokRParen {
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if isWord(tokens[k], "CONCURRENTLY") {
			concurrent = true
		}
		if isWord(tokens[k], "ON") {
			next := k + 1
			if next < len(tokens) && isWord(tokens[next], "ONLY") {
				next++
			}
			tbl, _ = parseTableName(tokens, next)
			break
		}
	}
	if concurrent || g.isTableAllowlisted(tbl) {
		return
	}
	g.addHazard(out, Hazard{
		Type:        HazardNonConcurrentIndex,
		Severity:    SeverityHigh,
		SQLState:    "54000",
		Message:     "Pyx Gatekeeper: Non-concurrent index creation blocked",
		Detail:      "Creating indexes without CONCURRENTLY takes a SHARE table lock, blocking write operations during index population. Use CREATE INDEX CONCURRENTLY.",
		Remediation: "Use CREATE [UNIQUE] INDEX CONCURRENTLY.",
		Table:       tbl,
	}, stmt)
}

func (g *Gatekeeper) inspectVacuum(tokens []Token, stmt Statement, out *[]Hazard) {
	isFull := false
	if len(tokens) >= 2 && isWord(tokens[1], "FULL") {
		isFull = true
	} else if len(tokens) >= 2 && tokens[1].Kind == TokLParen {
		end := skipBalancedParens(tokens, 1)
		if end > 2 && optionEnabled(tokens[2:end-1], "FULL") {
			isFull = true
		}
	}
	if !isFull {
		return
	}
	g.addHazard(out, Hazard{
		Type:        HazardVacuumFull,
		Severity:    SeverityHigh,
		SQLState:    "55P03",
		Message:     "Pyx Gatekeeper: VACUUM FULL execution prohibited",
		Detail:      "VACUUM FULL locks the entire table against both reads and writes until rewrites finish. Use pg_repack or incremental vacuum.",
		Remediation: "Use standard VACUUM or pg_repack for online table compaction.",
	}, stmt)
}

// inspectCTEBody inspects a CTE body, which may itself start with a WITH list
// before its data-modifying statement. depth bounds recursion on hostile nesting.
func (g *Gatekeeper) inspectCTEBody(body []Token, stmt Statement, out *[]Hazard, depth int) {
	if depth > 32 {
		return
	}
	body = stripOuterParens(body)
	if len(body) > 0 && isWord(body[0], "WITH") {
		rest, inner := splitLeadingCTEs(body)
		for _, b := range inner {
			g.inspectCTEBody(b, stmt, out, depth+1)
		}
		body = rest
	}
	g.inspectMutation(body, stmt, out)
}

func (g *Gatekeeper) inspectMutation(tokens []Token, stmt Statement, out *[]Hazard) {
	if len(tokens) < 2 || tokens[0].Kind != TokWord {
		return
	}

	var op string
	var table string
	var searchFrom int

	switch tokens[0].Upper {
	case "UPDATE":
		op = "UPDATE"
		var next int
		table, next = parseRelation(tokens, 1)
		if table == "" {
			return
		}
		// Locate top-level SET after table (and optional alias)
		setIdx := findTopLevelWord(tokens, next, "SET")
		if setIdx < 0 {
			return
		}
		searchFrom = setIdx + 1

	case "MERGE":
		g.inspectMerge(tokens, stmt, out)
		return

	case "DELETE":
		op = "DELETE"
		if !isWord(tokens[1], "FROM") {
			return
		}
		var next int
		table, next = parseRelation(tokens, 2)
		if table == "" {
			return
		}
		searchFrom = next

	default:
		return
	}

	if g.isTableAllowlisted(table) {
		return
	}

	whereIdx := findTopLevelWord(tokens, searchFrom, "WHERE")
	if whereIdx < 0 {
		g.addHazard(out, Hazard{
			Type:        HazardUnqualifiedMutation,
			Severity:    SeverityHigh,
			SQLState:    "54000",
			Message:     "Pyx Gatekeeper: Unqualified bulk table mutation prohibited",
			Detail:      fmt.Sprintf("%s statement on %q detected with zero WHERE qualification, which would mutate or delete all records in the table.", op, table),
			Remediation: "Supply an explicit row-filtering WHERE predicate.",
			Table:       table,
		}, stmt)
		return
	}

	// Extract top-level predicate tokens between WHERE and optional RETURNING
	predEnd := findTopLevelWord(tokens, whereIdx+1, "RETURNING")
	if predEnd < 0 {
		predEnd = len(tokens)
	}
	pred := tokens[whereIdx+1 : predEnd]
	if isTautology(pred) {
		g.addHazard(out, Hazard{
			Type:        HazardUnqualifiedMutation,
			Severity:    SeverityHigh,
			SQLState:    "54000",
			Message:     "Pyx Gatekeeper: Tautological WHERE clause on bulk table mutation prohibited",
			Detail:      fmt.Sprintf("%s statement on %q uses a tautological WHERE predicate that evaluates to true for every row.", op, table),
			Remediation: "Replace the always-true WHERE condition with a selective row predicate.",
			Table:       table,
		}, stmt)
	}
}

// truth is the set of values a predicate may take; a predicate Pyx cannot
// evaluate may take all three.
type truth uint8

const (
	mayTrue truth = 1 << iota
	mayFalse
	mayNull
	unknownTruth = mayTrue | mayFalse | mayNull
)

func truthOf(b bool) truth {
	if b {
		return mayTrue
	}
	return mayFalse
}

func (t truth) not() truth {
	out := t & mayNull
	if t&mayTrue != 0 {
		out |= mayFalse
	}
	if t&mayFalse != 0 {
		out |= mayTrue
	}
	return out
}

// and follows SQL's three-valued AND for every pair of possible values.
func (t truth) and(o truth) truth {
	out := (t | o) & mayFalse
	if t&mayTrue != 0 {
		out |= o
	}
	if o&mayTrue != 0 {
		out |= t
	}
	if t&mayNull != 0 && o&mayNull != 0 {
		out |= mayNull
	}
	return out
}

func (t truth) or(o truth) truth {
	return t.not().and(o.not()).not()
}

// isTautology reports whether a WHERE predicate is true for every row (TRUE,
// NOT FALSE, 1=1, 'a'='a', id=1 OR 1=1), while query-builder patterns such as
// WHERE 1=1 AND user_id = $1 are not.
func isTautology(tokens []Token) bool {
	return evalPredicate(tokens, 0) == mayTrue
}

// maxPredicateDepth bounds the work on hostile nesting; redundant parentheses
// do not count.
const maxPredicateDepth = 64

func evalPredicate(tokens []Token, depth int) truth {
	tokens = stripOuterParens(tokens)
	if len(tokens) == 0 || depth > maxPredicateDepth {
		return unknownTruth
	}
	if or := splitTopLevelKeyword(tokens, "OR"); len(or) > 1 {
		out := mayFalse
		for _, b := range or {
			out = out.or(evalPredicate(b, depth+1))
		}
		return out
	}
	if and := splitTopLevelKeyword(tokens, "AND"); len(and) > 1 {
		out := mayTrue
		for i := 0; i < len(and); i++ {
			if hasTopLevelWord(and[i], "BETWEEN") {
				i++ // this AND belongs to BETWEEN
				out = out.and(unknownTruth)
				continue
			}
			out = out.and(evalPredicate(and[i], depth+1))
		}
		return out
	}
	not := false
	for len(tokens) > 1 && isWord(tokens[0], "NOT") {
		not = !not
		tokens = tokens[1:]
	}
	out := evalAtom(tokens, depth)
	if not {
		out = out.not()
	}
	return out
}

// evalAtom evaluates a predicate without top-level AND, OR or leading NOT.
func evalAtom(tokens []Token, depth int) truth {
	n := len(tokens)
	if n == 1 {
		switch {
		case isWord(tokens[0], "TRUE"):
			return mayTrue
		case isWord(tokens[0], "FALSE"):
			return mayFalse
		case isWord(tokens[0], "NULL"):
			return mayNull
		}
		return unknownTruth
	}
	if tokens[0].Kind == TokLParen && skipBalancedParens(tokens, 0) == n {
		return evalPredicate(tokens, depth+1)
	}

	// <expr> IS [NOT] { TRUE | FALSE | NULL | UNKNOWN }
	is := findTopLevelWord(tokens, 0, "IS")
	if is > 0 && (is == n-2 || is == n-3 && isWord(tokens[is+1], "NOT")) {
		var want truth
		switch tokens[n-1].Upper {
		case "TRUE":
			want = mayTrue
		case "FALSE":
			want = mayFalse
		case "NULL", "UNKNOWN":
			want = mayNull
		default:
			return unknownTruth
		}
		val := evalPredicate(tokens[:is], depth+1)
		if inner := stripOuterParens(tokens[:is]); len(inner) == 1 && want == mayNull &&
			(inner[0].Kind == TokNumber || inner[0].Kind == TokString) {
			val = mayTrue // some value, never NULL
		}
		out := unknownTruth
		if val&want == 0 {
			out = mayFalse
		} else if val == want {
			out = mayTrue
		}
		if is == n-3 {
			out = out.not()
		}
		return out
	}

	// <literal> <operator> <literal>
	parens := 0
	for i, tok := range tokens {
		switch tok.Kind {
		case TokLParen:
			parens++
		case TokRParen:
			parens--
		case TokOp:
			if parens != 0 {
				continue
			}
			switch tok.Raw {
			case "=", "<>", "!=", "<", "<=", ">", ">=":
			default:
				return unknownTruth
			}
			lhs, rhs := stripOuterParens(tokens[:i]), stripOuterParens(tokens[i+1:])
			if len(lhs) == 1 && len(rhs) == 1 && constComparable(lhs[0], rhs[0]) {
				return truthOf(evalConstComparison(lhs[0], tok.Raw, rhs[0]))
			}
			return unknownTruth
		}
	}
	return unknownTruth
}

func evalConstComparison(lhs Token, op string, rhs Token) bool {
	// Numeric comparison, also of a number with a quoted one
	if (lhs.Kind == TokNumber && (rhs.Kind == TokNumber || rhs.Kind == TokString)) ||
		(lhs.Kind == TokString && rhs.Kind == TokNumber) {
		a, err1 := strconv.ParseFloat(lhs.Raw, 64)
		b, err2 := strconv.ParseFloat(rhs.Raw, 64)
		if err1 != nil || err2 != nil {
			return false
		}
		switch op {
		case "=":
			return a == b
		case "!=", "<>":
			return a != b
		case "<":
			return a < b
		case "<=":
			return a <= b
		case ">":
			return a > b
		case ">=":
			return a >= b
		}
		return false
	}

	// String literal comparison
	if lhs.Kind == TokString && rhs.Kind == TokString {
		switch op {
		case "=":
			return lhs.Raw == rhs.Raw
		case "!=", "<>":
			return lhs.Raw != rhs.Raw
		case "<":
			return lhs.Raw < rhs.Raw
		case "<=":
			return lhs.Raw <= rhs.Raw
		case ">":
			return lhs.Raw > rhs.Raw
		case ">=":
			return lhs.Raw >= rhs.Raw
		}
		return false
	}

	// Boolean literal comparison
	lb, ok1 := parseBoolWord(lhs)
	rb, ok2 := parseBoolWord(rhs)
	if ok1 && ok2 {
		switch op {
		case "=":
			return lb == rb
		case "!=", "<>":
			return lb != rb
		}
	}
	return false
}

func parseBoolWord(t Token) (bool, bool) {
	if t.Kind != TokWord {
		return false, false
	}
	if t.Upper == "TRUE" {
		return true, true
	}
	if t.Upper == "FALSE" {
		return false, true
	}
	return false, false
}

// stripOuterParens removes every pair of parentheses that encloses all of
// tokens, in one pass, so deep nesting costs linear time.
func stripOuterParens(tokens []Token) []Token {
	open := 0
	for open < len(tokens) && tokens[open].Kind == TokLParen {
		open++
	}
	closing := 0
	for closing < len(tokens)-open && tokens[len(tokens)-1-closing].Kind == TokRParen {
		closing++
	}
	// Leading parentheses still open after the middle are the ones that can
	// match the trailing run; low is the fewest that stay open throughout.
	depth, low := open, open
	for _, tok := range tokens[open : len(tokens)-closing] {
		switch tok.Kind {
		case TokLParen:
			depth++
		case TokRParen:
			depth--
			low = min(low, depth)
		}
	}
	// The trailing run first closes depth-low inner ones, then low outer ones.
	if low <= 0 || closing != depth {
		return tokens
	}
	return tokens[low : len(tokens)-low]
}

func splitTopLevelKeyword(tokens []Token, kw string) [][]Token {
	var parts [][]Token
	depth := 0
	start := 0
	for i, tok := range tokens {
		switch tok.Kind {
		case TokLParen:
			depth++
		case TokRParen:
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && isWord(tok, kw) {
				parts = append(parts, tokens[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, tokens[start:])
	return parts
}

func splitTopLevelComma(tokens []Token) [][]Token {
	var parts [][]Token
	depth := 0
	start := 0
	for i, tok := range tokens {
		switch tok.Kind {
		case TokLParen:
			depth++
		case TokRParen:
			if depth > 0 {
				depth--
			}
		case TokComma:
			if depth == 0 {
				if i > start {
					parts = append(parts, tokens[start:i])
				}
				start = i + 1
			}
		}
	}
	if start < len(tokens) {
		parts = append(parts, tokens[start:])
	}
	return parts
}

func splitLeadingCTEs(tokens []Token) (rest []Token, bodies [][]Token) {
	i := 1 // skip WITH
	if i < len(tokens) && isWord(tokens[i], "RECURSIVE") {
		i++
	}
	for i < len(tokens) {
		// CTE name
		if tokens[i].Kind != TokWord && tokens[i].Kind != TokIdent {
			return tokens[i:], bodies
		}
		i++
		// Optional column list (...)
		if i < len(tokens) && tokens[i].Kind == TokLParen {
			i = skipBalancedParens(tokens, i)
		}
		// Expect AS
		if i >= len(tokens) || !isWord(tokens[i], "AS") {
			return tokens[i:], bodies
		}
		i++
		// Optional NOT MATERIALIZED / MATERIALIZED
		if i < len(tokens) && isWord(tokens[i], "NOT") {
			i++
		}
		if i < len(tokens) && isWord(tokens[i], "MATERIALIZED") {
			i++
		}
		if i >= len(tokens) || tokens[i].Kind != TokLParen {
			return tokens[i:], bodies
		}
		end := skipBalancedParens(tokens, i)
		if end > i+1 {
			bodies = append(bodies, tokens[i+1:end-1])
		}
		i = end
		// SEARCH ... SET column and CYCLE ... USING column belong to the CTE.
		if i < len(tokens) && isWord(tokens[i], "SEARCH") {
			if set := findTopLevelWord(tokens, i, "SET"); set >= 0 {
				i = min(set+2, len(tokens))
			}
		}
		if i < len(tokens) && isWord(tokens[i], "CYCLE") {
			if using := findTopLevelWord(tokens, i, "USING"); using >= 0 {
				i = min(using+2, len(tokens))
			}
		}
		if i < len(tokens) && tokens[i].Kind == TokComma {
			i++
			continue
		}
		return tokens[i:], bodies
	}
	return nil, bodies
}

func skipBalancedParens(tokens []Token, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(tokens); i++ {
		if tokens[i].Kind == TokLParen {
			depth++
		} else if tokens[i].Kind == TokRParen {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(tokens)
}

func parseTableName(tokens []Token, start int) (string, int) {
	if start >= len(tokens) {
		return "", start
	}
	if tokens[start].Kind != TokWord && tokens[start].Kind != TokIdent {
		return "", start
	}
	var parts []string
	parts = append(parts, tokens[start].Raw)
	i := start + 1
	for i+1 < len(tokens) && tokens[i].Kind == TokDot && (tokens[i+1].Kind == TokWord || tokens[i+1].Kind == TokIdent) {
		parts = append(parts, tokens[i+1].Raw)
		i += 2
	}
	return strings.Join(parts, "."), i
}

// parseRelation reads the table a statement names: [ONLY] name, name * and
// ONLY (name) are the forms PostgreSQL accepts.
func parseRelation(tokens []Token, i int) (string, int) {
	if i < len(tokens) && isWord(tokens[i], "ONLY") {
		i++
		if i < len(tokens) && tokens[i].Kind == TokLParen {
			name, _ := parseTableName(tokens, i+1)
			return name, skipBalancedParens(tokens, i)
		}
	}
	name, next := parseTableName(tokens, i)
	if name != "" && next < len(tokens) && tokens[next].Kind == TokOp && tokens[next].Raw == "*" {
		next++ // "name *" includes descendant tables
	}
	return name, next
}

// createTableQuery returns the query of CREATE TABLE ... AS, or nil.
func createTableQuery(tokens []Token) []Token {
	for i := 1; i < len(tokens) && tokens[i].Kind == TokWord; i++ {
		switch tokens[i].Upper {
		case "GLOBAL", "LOCAL", "TEMP", "TEMPORARY", "UNLOGGED":
			continue
		case "TABLE":
			if as := findTopLevelWord(tokens, i+1, "AS"); as >= 0 {
				return tokens[as+1:]
			}
		}
		break
	}
	return nil
}

func parseTableList(tokens []Token, start int, stopWords map[string]bool) []string {
	var tables []string
	i := start
	for i < len(tokens) {
		if tokens[i].Kind == TokWord && stopWords[tokens[i].Upper] {
			break
		}
		tbl, next := parseRelation(tokens, i)
		// An entry Pyx cannot read stays in the list as "", which no allowlist covers.
		tables = append(tables, tbl)
		if tbl == "" {
			break
		}
		i = next
		if i < len(tokens) && tokens[i].Kind == TokComma {
			i++
			continue
		}
		break
	}
	return tables
}

func findTopLevelWord(tokens []Token, start int, upper string) int {
	depth := 0
	for i := start; i < len(tokens); i++ {
		switch tokens[i].Kind {
		case TokLParen:
			depth++
		case TokRParen:
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && isWord(tokens[i], upper) {
				return i
			}
		}
	}
	return -1
}

func hasTopLevelWord(tokens []Token, upper string) bool {
	return findTopLevelWord(tokens, 0, upper) >= 0
}

// optionEnabled reports whether a parenthesized option list turns optUpper on.
// As in PostgreSQL, the last mention counts and the name may be quoted.
func optionEnabled(optTokens []Token, optUpper string) bool {
	enabled := false
	for i := 0; i < len(optTokens); i++ {
		if !isName(optTokens[i], optUpper) {
			continue
		}
		enabled = true
		if i+1 < len(optTokens) && optTokens[i+1].Kind != TokComma {
			i++
			switch strings.ToUpper(optTokens[i].Raw) {
			case "FALSE", "OFF", "0":
				enabled = false
			}
		}
	}
	return enabled
}

func isWord(t Token, upper string) bool {
	return t.Kind == TokWord && t.Upper == upper
}
