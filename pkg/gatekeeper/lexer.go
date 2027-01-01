package gatekeeper

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// TokenKind classifies lexical tokens extracted from PostgreSQL SQL input.
type TokenKind int

const (
	TokWord   TokenKind = iota // Unquoted keyword or identifier
	TokIdent                   // Double-quoted identifier
	TokString                  // Single-quoted or dollar-quoted string literal
	TokNumber                  // Numeric literal
	TokOp                      // Operator (=, <>, !=, <=, >=, ::, etc.)
	TokLParen                  // (
	TokRParen                  // )
	TokComma                   // ,
	TokSemi                    // ;
	TokDot                     // .
	TokParam                   // Positional parameter ($1, $2, ...)
)

// Token represents a single PostgreSQL lexical token with 1-based line tracking.
type Token struct {
	Kind  TokenKind
	Raw   string
	Upper string
	Line  int
}

// Statement represents a single top-level SQL statement separated by semicolons.
type Statement struct {
	Index  int // 1-based statement index within the batch/file
	Line   int // 1-based starting line of the first token
	Tokens []Token
}

// LexStatements tokenizes PostgreSQL SQL input, stripping line comments (--),
// nested block comments (/* /* ... */ */), and preserving string literals,
// dollar-quoted strings, and double-quoted identifiers as distinct tokens,
// then splits the stream into top-level semicolon-delimited statements.
func LexStatements(sql string) []Statement {
	// psql drops a byte-order mark at the start of a file; the server rejects it.
	tokens := lexTokens(strings.TrimPrefix(sql, "\ufeff"))
	if len(tokens) == 0 {
		return nil
	}

	// Statements are capped subslices of the token stream (top-level ';' excluded),
	// so splitting allocates nothing per token.
	var stmts []Statement
	parenDepth := 0
	inBody := false // between BEGIN ATOMIC and END of a CREATE FUNCTION
	start := 0

	flush := func(end int) {
		if end > start {
			stmts = append(stmts, Statement{
				Index:  len(stmts) + 1,
				Line:   tokens[start].Line,
				Tokens: tokens[start:end:end],
			})
		}
		start = end + 1
	}

	for i, tok := range tokens {
		switch tok.Kind {
		case TokWord:
			// The ';' inside an SQL-standard function body do not end the CREATE.
			// Each body statement ends with one, so the END that closes the body
			// follows a ';', and the END of a CASE or an alias "end" never does.
			if parenDepth > 0 || i == start {
				continue
			}
			prev := tokens[i-1]
			if !inBody {
				inBody = tok.Upper == "ATOMIC" && isWord(prev, "BEGIN") && createsRoutine(tokens[start:i])
			} else if tok.Upper == "END" && (prev.Kind == TokSemi || isWord(prev, "ATOMIC")) {
				inBody = false
			}
		case TokLParen:
			parenDepth++
		case TokRParen:
			if parenDepth > 0 {
				parenDepth--
			}
		case TokSemi:
			if parenDepth == 0 && !inBody {
				flush(i)
			}
		}
	}
	flush(len(tokens))
	return stmts
}

// createsRoutine reports whether t starts CREATE [OR REPLACE] FUNCTION or PROCEDURE.
func createsRoutine(t []Token) bool {
	if !isWord(t[0], "CREATE") {
		return false
	}
	i := 1
	if len(t) > 3 && isWord(t[1], "OR") && isWord(t[2], "REPLACE") {
		i = 3
	}
	return i < len(t) && (isWord(t[i], "FUNCTION") || isWord(t[i], "PROCEDURE"))
}

func lexTokens(sql string) []Token {
	// Typical SQL averages well over four bytes per token; presizing avoids
	// repeated regrowth of the token slice.
	tokens := make([]Token, 0, len(sql)/4+1)
	n := len(sql)
	i := 0
	line := 1
	var unicode []int // indexes of U& literals

	for i < n {
		ch := sql[i]

		// Whitespace
		// Vertical tab is whitespace to PostgreSQL 17+'s scanner (16 rejects it).
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\f' || ch == '\v' {
			if ch == '\n' {
				line++
			}
			i++
			continue
		}

		// Single-line comment: -- ... \n
		if ch == '-' && i+1 < n && sql[i+1] == '-' {
			i += 2
			// PostgreSQL ends a line comment at a carriage return too.
			for i < n && sql[i] != '\n' && sql[i] != '\r' {
				i++
			}
			continue
		}

		// Nested block comment: /* ... /* ... */ ... */
		if ch == '/' && i+1 < n && sql[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if sql[i] == '\n' {
					line++
					i++
					continue
				}
				if sql[i] == '/' && i+1 < n && sql[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if sql[i] == '*' && i+1 < n && sql[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				i++
			}
			continue
		}

		if ch == '\\' {
			length, ends := psqlCommand(sql[i:])
			if ends {
				tokens = append(tokens, Token{Kind: TokSemi, Raw: ";", Upper: ";", Line: line})
			}
			i += length
			continue
		}

		// Unicode escapes: U&'...' and U&"..." [UESCAPE 'c']
		if (ch == 'U' || ch == 'u') && i+2 < n && sql[i+1] == '&' && (sql[i+2] == '\'' || sql[i+2] == '"') {
			unicode = append(unicode, len(tokens))
			i += 2
			continue
		}

		// Escape string literal: E'...' or e'...'
		if (ch == 'E' || ch == 'e') && i+1 < n && sql[i+1] == '\'' {
			startLine := line
			i += 2
			var sb strings.Builder
			for i < n {
				c := sql[i]
				if c == '\n' {
					line++
				}
				if c == '\\' && i+1 < n {
					if sql[i+1] == '\n' {
						line++
					}
					i += unescape(sql[i:], &sb)
					continue
				}
				if c == '\'' {
					if i+1 < n && sql[i+1] == '\'' {
						sb.WriteByte('\'')
						i += 2
						continue
					}
					i++
					if skip, lines := stringContinuation(sql[i:]); skip > 0 {
						i += skip
						line += lines
						continue
					}
					break
				}
				sb.WriteByte(c)
				i++
			}
			val := sb.String()
			tokens = append(tokens, Token{Kind: TokString, Raw: val, Upper: strings.ToUpper(val), Line: startLine})
			continue
		}

		// Standard single-quoted string: '...'
		if ch == '\'' {
			startLine := line
			i++
			var sb strings.Builder
			for i < n {
				c := sql[i]
				if c == '\n' {
					line++
				}
				if c == '\'' {
					if i+1 < n && sql[i+1] == '\'' {
						sb.WriteByte('\'')
						i += 2
						continue
					}
					i++
					if skip, lines := stringContinuation(sql[i:]); skip > 0 {
						i += skip
						line += lines
						continue
					}
					break
				}
				sb.WriteByte(c)
				i++
			}
			val := sb.String()
			tokens = append(tokens, Token{Kind: TokString, Raw: val, Upper: strings.ToUpper(val), Line: startLine})
			continue
		}

		// Double-quoted identifier: "..."
		if ch == '"' {
			startLine := line
			i++
			var sb strings.Builder
			for i < n {
				c := sql[i]
				if c == '\n' {
					line++
				}
				if c == '"' {
					if i+1 < n && sql[i+1] == '"' {
						sb.WriteByte('"')
						i += 2
						continue
					}
					i++
					break
				}
				sb.WriteByte(c)
				i++
			}
			val := sb.String()
			tokens = append(tokens, Token{Kind: TokIdent, Raw: val, Upper: strings.ToUpper(val), Line: startLine})
			continue
		}

		// Dollar-quoted string ($tag$...$tag$) or positional parameter ($1)
		if ch == '$' {
			startLine := line
			if tag, tagLen, ok := matchDollarTag(sql[i:]); ok {
				i += tagLen
				contentStart := i
				closed := false
				for i < n {
					if strings.HasPrefix(sql[i:], tag) {
						val := sql[contentStart:i]
						i += len(tag)
						tokens = append(tokens, Token{Kind: TokString, Raw: val, Upper: strings.ToUpper(val), Line: startLine})
						closed = true
						break
					}
					if sql[i] == '\n' {
						line++
					}
					i++
				}
				if !closed {
					// Unterminated dollar-quoted literal consumes to EOF
					val := sql[contentStart:]
					tokens = append(tokens, Token{Kind: TokString, Raw: val, Upper: strings.ToUpper(val), Line: startLine})
				}
				continue
			}
			if i+1 < n && isASCIIDigit(sql[i+1]) {
				j := i + 1
				for j < n && isASCIIDigit(sql[j]) {
					j++
				}
				raw := sql[i:j]
				tokens = append(tokens, Token{Kind: TokParam, Raw: raw, Upper: raw, Line: startLine})
				i = j
				continue
			}
			tokens = append(tokens, Token{Kind: TokOp, Raw: "$", Upper: "$", Line: startLine})
			i++
			continue
		}

		// Single-char structural punctuation
		switch ch {
		case '(':
			tokens = append(tokens, Token{Kind: TokLParen, Raw: "(", Upper: "(", Line: line})
			i++
			continue
		case ')':
			tokens = append(tokens, Token{Kind: TokRParen, Raw: ")", Upper: ")", Line: line})
			i++
			continue
		case ',':
			tokens = append(tokens, Token{Kind: TokComma, Raw: ",", Upper: ",", Line: line})
			i++
			continue
		case ';':
			tokens = append(tokens, Token{Kind: TokSemi, Raw: ";", Upper: ";", Line: line})
			i++
			continue
		case '.':
			tokens = append(tokens, Token{Kind: TokDot, Raw: ".", Upper: ".", Line: line})
			i++
			continue
		}

		// Numeric literal
		if isASCIIDigit(ch) {
			start := i
			if j := i + 2; j < n && ch == '0' && strings.IndexByte("xXoObB", sql[i+1]) >= 0 && isHexDigit(sql[j]) {
				// PostgreSQL 16: 0x1F, 0o17, 0b11, digits grouped with _
				for j < n && (isHexDigit(sql[j]) || sql[j] == '_') {
					j++
				}
				raw := sql[start:j]
				tokens = append(tokens, Token{Kind: TokNumber, Raw: raw, Upper: raw, Line: line})
				i = j
				continue
			}
			for i < n && (isASCIIDigit(sql[i]) || sql[i] == '_' && i+1 < n && isASCIIDigit(sql[i+1])) {
				i++
			}
			if i < n && sql[i] == '.' && i+1 < n && isASCIIDigit(sql[i+1]) {
				i++
				for i < n && isASCIIDigit(sql[i]) {
					i++
				}
			}
			// Exponent: 1e3, 2.5E-1
			if i < n && (sql[i] == 'e' || sql[i] == 'E') {
				j := i + 1
				if j < n && (sql[j] == '+' || sql[j] == '-') {
					j++
				}
				if j < n && isASCIIDigit(sql[j]) {
					for j < n && isASCIIDigit(sql[j]) {
						j++
					}
					i = j
				}
			}
			raw := sql[start:i]
			tokens = append(tokens, Token{Kind: TokNumber, Raw: raw, Upper: raw, Line: line})
			continue
		}

		// Unquoted keyword or identifier
		if isIdentStart(ch) {
			start := i
			i++
			for i < n && isIdentCont(sql[i]) {
				i++
			}
			raw := sql[start:i]
			tokens = append(tokens, Token{Kind: TokWord, Raw: raw, Upper: strings.ToUpper(raw), Line: line})
			continue
		}

		// Multi-char operators
		if i+1 < n {
			two := sql[i : i+2]
			switch two {
			case "<>", "!=", "<=", ">=", "::", "||", "->":
				tokens = append(tokens, Token{Kind: TokOp, Raw: two, Upper: two, Line: line})
				i += 2
				continue
			}
		}

		// Single-char operator
		raw := string(ch)
		tokens = append(tokens, Token{Kind: TokOp, Raw: raw, Upper: raw, Line: line})
		i++
	}

	if len(unicode) > 0 {
		tokens = decodeUnicodeLiterals(tokens, unicode)
	}
	return tokens
}

// decodeUnicodeLiterals resolves the \XXXX and \+XXXXXX escapes of the U&
// literals at the given indexes and drops their UESCAPE clauses.
func decodeUnicodeLiterals(tokens []Token, at []int) []Token {
	out := tokens[:0]
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if len(at) > 0 && at[0] == i {
			at = at[1:]
			esc := byte('\\')
			if i+2 < len(tokens) && isWord(tokens[i+1], "UESCAPE") && tokens[i+2].Kind == TokString && len(tokens[i+2].Raw) == 1 {
				esc = tokens[i+2].Raw[0]
				i += 2
			}
			tok.Raw = decodeUnicode(tok.Raw, esc)
			tok.Upper = strings.ToUpper(tok.Raw)
		}
		out = append(out, tok)
	}
	return out
}

func decodeUnicode(s string, esc byte) string {
	if strings.IndexByte(s, esc) < 0 {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); {
		if s[i] != esc {
			sb.WriteByte(s[i])
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == esc {
			sb.WriteByte(esc)
			i += 2
			continue
		}
		from, width := i+1, 4
		if from < len(s) && s[from] == '+' {
			from, width = from+1, 6
		}
		if from+width <= len(s) {
			if v, err := strconv.ParseUint(s[from:from+width], 16, 32); err == nil {
				sb.WriteRune(rune(v))
				i = from + width
				continue
			}
		}
		sb.WriteByte(esc) // not an escape: the server rejects the literal
		i++
	}
	return sb.String()
}

// unescape decodes the backslash escape at the start of s (which holds at least
// two bytes) as PostgreSQL's E'...' strings do, and returns its length.
func unescape(s string, sb *strings.Builder) int {
	digits := func(from, max, base int) (uint32, int) {
		end := from
		for end < len(s) && end-from < max {
			if _, err := strconv.ParseUint(s[end:end+1], base, 8); err != nil {
				break
			}
			end++
		}
		v, _ := strconv.ParseUint(s[from:end], base, 32)
		return uint32(v), end
	}
	switch c := s[1]; c {
	case 'b':
		sb.WriteByte('\b')
	case 'f':
		sb.WriteByte('\f')
	case 'n':
		sb.WriteByte('\n')
	case 'r':
		sb.WriteByte('\r')
	case 't':
		sb.WriteByte('\t')
	case '0', '1', '2', '3', '4', '5', '6', '7':
		v, end := digits(1, 3, 8)
		sb.WriteByte(byte(v))
		return end
	case 'x':
		if v, end := digits(2, 2, 16); end > 2 {
			sb.WriteByte(byte(v))
			return end
		}
		sb.WriteByte(c)
	case 'u', 'U':
		want := 4
		if c == 'U' {
			want = 8
		}
		if v, end := digits(2, want, 16); end == 2+want {
			sb.WriteRune(rune(v))
			return end
		}
		sb.WriteByte(c)
	default:
		sb.WriteByte(c)
	}
	return 2
}

// stringContinuation reports how many bytes follow a closing quote up to and
// including the quote that continues the same literal: PostgreSQL joins string
// pieces separated by whitespace with at least one newline, and the pieces
// after the first keep its escape rules. It returns 0 when the literal ends.
func stringContinuation(s string) (skip, lines int) {
	newline := false
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == '\n' || c == '\r':
			newline = true
			if c == '\n' {
				lines++
			}
			i++
		case c == ' ' || c == '\t' || c == '\f' || c == '\v':
			i++
		case c == '-' && i+1 < len(s) && s[i+1] == '-':
			for i < len(s) && s[i] != '\n' && s[i] != '\r' {
				i++
			}
		case c == '\'' && newline:
			return i + 1, lines
		default:
			return 0, 0
		}
	}
	return 0, 0
}

func matchDollarTag(s string) (tag string, length int, ok bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", 0, false
	}
	if s[1] == '$' {
		return "$$", 2, true
	}
	if !isIdentStart(s[1]) {
		return "", 0, false
	}
	j := 2
	for j < len(s) && (isIdentStart(s[j]) || isASCIIDigit(s[j])) {
		j++
	}
	if j < len(s) && s[j] == '$' {
		return s[:j+1], j + 1, true
	}
	return "", 0, false
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isHexDigit(b byte) bool {
	return isASCIIDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80
}

func isIdentCont(b byte) bool {
	return isIdentStart(b) || isASCIIDigit(b) || b == '$'
}

// ParsePGDuration parses PostgreSQL timeout parameter values such as
// '2s', '500ms', '1min', '100 us', '0', or bare integer milliseconds (e.g. 2000).
// Returns (duration, true) on success, or (0, false) if unparseable.
func ParsePGDuration(raw string) (time.Duration, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if strings.EqualFold(s, "default") {
		return 0, true
	}

	// Split the leading number from the optional unit suffix.
	idx := 0
	for idx < len(s) && (isASCIIDigit(s[idx]) || s[idx] == '.') {
		idx++
	}
	if idx == 0 {
		return 0, false
	}
	if idx < len(s) && (s[idx] == 'e' || s[idx] == 'E') {
		j := idx + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < len(s) && isASCIIDigit(s[j]) {
			for j < len(s) && isASCIIDigit(s[j]) {
				j++
			}
			idx = j
		}
	}
	numStr := s[:idx]
	unit := strings.ToLower(strings.TrimSpace(s[idx:]))

	val, err := strconv.ParseFloat(numStr, 64)
	if err != nil || val < 0 {
		return 0, false
	}

	var mult time.Duration
	switch unit {
	case "", "ms":
		// PostgreSQL default unit for lock_timeout / statement_timeout is milliseconds.
		mult = time.Millisecond
	case "us":
		mult = time.Microsecond
	case "s":
		mult = time.Second
	case "min":
		mult = time.Minute
	case "h":
		mult = time.Hour
	case "d":
		mult = 24 * time.Hour
	default:
		return 0, false
	}

	// PostgreSQL keeps these settings as whole milliseconds in 32 bits, so
	// '100us' is 0, which means no timeout at all.
	ms := math.RoundToEven(val * float64(mult) / float64(time.Millisecond))
	if ms > math.MaxInt32 {
		return 0, false
	}
	return time.Duration(ms) * time.Millisecond, true
}
