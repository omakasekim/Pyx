package gatekeeper

// maxDoDepth bounds DO blocks nested through EXECUTE 'DO ...'.
const maxDoDepth = 8

// doStatements returns the SQL statements inside a DO block's PL/pgSQL body, in
// source order and with the control keywords before them (BEGIN, IF ... THEN,
// ELSE, LOOP, ...) removed. It assumes every branch runs. EXECUTE of a string
// literal, or of format() with one, yields the statements in that literal.
// Line numbers are those of the whole input.
func doStatements(tokens []Token, depth int) []Statement {
	if depth >= maxDoDepth {
		return nil
	}
	var body *Token
	for i := 1; i < len(tokens); i++ {
		if isWord(tokens[i], "LANGUAGE") && i+1 < len(tokens) {
			i++
			if !isName(tokens[i], "plpgsql") && !(tokens[i].Kind == TokString && tokens[i].Upper == "PLPGSQL") {
				return nil // another language's body is not SQL
			}
			continue
		}
		if tokens[i].Kind == TokString && body == nil {
			body = &tokens[i]
		}
	}
	if body == nil {
		return nil
	}
	var out []Statement
	add := func(toks []Token) {
		if isWord(toks[0], "DO") {
			out = append(out, doStatements(toks, depth+1)...)
			return
		}
		out = append(out, Statement{Line: toks[0].Line, Tokens: toks})
	}
	run := func(toks []Token) {
		if len(toks) == 0 {
			return
		}
		if !isWord(toks[0], "EXECUTE") {
			add(toks)
			return
		}
		lit, whole := executeLiteral(toks)
		if lit == nil {
			return
		}
		for _, inner := range lexAt(lit.Raw, lit.Line) {
			if !whole {
				// The rest of the text is built at run time, so a WHERE that is
				// not in the literal proves nothing.
				switch inner.Tokens[0].Upper {
				case "UPDATE", "DELETE", "MERGE", "WITH":
					continue
				}
			}
			add(inner.Tokens)
		}
	}
	for _, st := range lexAt(body.Raw, body.Line) {
		run(stripControl(st.Tokens, run))
	}
	return out
}

// lexAt lexes sql that starts on the given line of the input.
func lexAt(sql string, line int) []Statement {
	stmts := LexStatements(sql)
	for i := range stmts {
		for j := range stmts[i].Tokens {
			stmts[i].Tokens[j].Line += line - 1
		}
	}
	return stmts
}

// stripControl removes PL/pgSQL control keywords in front of a statement. The
// query a FOR loop runs over (FOR r IN DELETE ... RETURNING * LOOP) goes to loop.
func stripControl(t []Token, loop func([]Token)) []Token {
	for len(t) > 0 {
		end := ""
		switch {
		case isWord(t[0], "BEGIN"), isWord(t[0], "ELSE"), isWord(t[0], "LOOP"):
			t = t[1:]
			continue
		case len(t) > 4 && t[0].Raw == "<" && t[1].Raw == "<" && t[3].Raw == ">" && t[4].Raw == ">":
			t = t[5:] // <<label>>
			continue
		case isWord(t[0], "IF"), isWord(t[0], "ELSIF"), isWord(t[0], "ELSEIF"),
			isWord(t[0], "EXCEPTION"), isWord(t[0], "WHEN"), isWord(t[0], "CASE"):
			end = "THEN"
		case isWord(t[0], "FOR"), isWord(t[0], "FOREACH"), isWord(t[0], "WHILE"):
			end = "LOOP"
		default:
			return t
		}
		i := findTopLevelWordCase(t[1:], 0, end)
		if i < 0 {
			return nil
		}
		if isWord(t[0], "FOR") {
			if in := findTopLevelWord(t[:i+1], 1, "IN"); in >= 0 {
				loop(t[in+1 : i+1])
			}
		}
		t = t[i+2:]
	}
	return t
}

// executeLiteral returns the literal a PL/pgSQL EXECUTE starts with, and
// whether that literal is the whole command text.
func executeLiteral(t []Token) (lit *Token, whole bool) {
	if len(t) > 1 && t[1].Kind == TokLParen {
		// EXECUTE ('...') [INTO ...] [USING ...]
		end := skipBalancedParens(t, 1)
		t = append(append([]Token{t[0]}, stripOuterParens(t[1:end])...), t[end:]...)
	}
	switch {
	case len(t) > 1 && t[1].Kind == TokString:
		return &t[1], len(t) == 2 || isWord(t[2], "USING") || isWord(t[2], "INTO")
	case len(t) > 3 && isWord(t[1], "FORMAT") && t[2].Kind == TokLParen && t[3].Kind == TokString:
		return &t[3], false
	}
	return nil, false
}

// applyDoStatement follows lock_timeout changes made inside a DO block. BEGIN
// and END there are block delimiters, but COMMIT and ROLLBACK end the
// transaction and start a new one, whose settings start keeps.
func (s *SessionState) applyDoStatement(t []Token, start *lockTimeoutState) {
	switch t[0].Upper {
	case "SET", "RESET", "SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE":
		s.ApplyTokens(t)
	case "COMMIT", "ROLLBACK":
		if t[0].Upper == "ROLLBACK" {
			s.restoreLockTimeout(*start)
		}
		s.ResetLocal()
		*start = s.captureLockTimeout()
	case "PERFORM":
		s.applySetConfig(t)
	}
}

// inspectDo checks each statement of a DO block against the session state at
// that point of the block.
func (g *Gatekeeper) inspectDo(stmt Statement, session *SessionState) []Hazard {
	var hazards []Hazard
	start := session.captureLockTimeout()
	for _, st := range doStatements(stmt.Tokens, 0) {
		st.Index = stmt.Index
		before := *session
		session.applyDoStatement(st.Tokens, &start)
		g.checkTimeoutChange(&before, session, st, &hazards)
		g.inspectExecuted(st.Tokens, st, session, &hazards)
	}
	return hazards
}
