package gatekeeper

import (
	"fmt"
	"strconv"
)

// inspectMerge applies the bulk-mutation rule to MERGE:
//
//	MERGE INTO [ONLY] target [*] [[AS] alias] USING source ON cond
//	  WHEN MATCHED [AND c] THEN { UPDATE SET ... | DELETE | DO NOTHING }
//	  WHEN NOT MATCHED [BY TARGET] [AND c] THEN { INSERT ... | DO NOTHING }
//	  WHEN NOT MATCHED BY SOURCE [AND c] THEN { UPDATE SET ... | DELETE | DO NOTHING }
//	  [RETURNING ...]
//
// A WHEN MATCHED action reaches every target row that satisfies ON, so ON plus
// the clause's AND condition plays the part of DELETE/UPDATE's WHERE. A WHEN NOT
// MATCHED BY SOURCE action reaches every target row that fails ON, so a
// contradictory ON (FALSE, 1=0) with no AND condition reaches all of them.
func (g *Gatekeeper) inspectMerge(tokens []Token, stmt Statement, out *[]Hazard) {
	if len(tokens) < 3 || !isWord(tokens[1], "INTO") {
		return
	}
	i := 2
	if i < len(tokens) && isWord(tokens[i], "ONLY") {
		i++
	}
	table, next := parseTableName(tokens, i)
	if table == "" || g.isTableAllowlisted(table) {
		return
	}
	usingIdx := findTopLevelWordCase(tokens, next, "USING")
	if usingIdx < 0 {
		return
	}
	onIdx := findTopLevelWordCase(tokens, usingIdx+1, "ON")
	if onIdx < 0 {
		return
	}
	when := findTopLevelWordCase(tokens, onIdx+1, "WHEN")
	if when < 0 {
		return
	}
	on := tokens[onIdx+1 : when]
	onAlwaysTrue := isTautology(on)
	onAlwaysFalse := isContradiction(on)
	if !onAlwaysTrue && !onAlwaysFalse {
		return
	}

	for when >= 0 {
		end := findTopLevelWordCase(tokens, when+1, "WHEN")
		clauseEnd := end
		if clauseEnd < 0 {
			clauseEnd = findTopLevelWordCase(tokens, when+1, "RETURNING")
			if clauseEnd < 0 {
				clauseEnd = len(tokens)
			}
		}
		clause := tokens[when+1 : clauseEnd]
		when = end

		j := 0
		bySource := false
		switch {
		case len(clause) > 0 && isWord(clause[0], "MATCHED"):
			j = 1
		case len(clause) > 1 && isWord(clause[0], "NOT") && isWord(clause[1], "MATCHED"):
			j = 2
			if j+1 < len(clause) && isWord(clause[j], "BY") && isWord(clause[j+1], "SOURCE") {
				bySource = true
				j += 2
			} else {
				continue // NOT MATCHED [BY TARGET] only inserts
			}
		default:
			continue
		}
		then := findTopLevelWordCase(clause, j, "THEN")
		if then < 0 || then+1 >= len(clause) {
			continue
		}
		action := clause[then+1].Upper
		if clause[then+1].Kind != TokWord || (action != "DELETE" && action != "UPDATE") {
			continue
		}
		if j < then {
			if !isWord(clause[j], "AND") || !isTautology(clause[j+1:then]) {
				continue // the clause has its own row filter
			}
		}
		if (bySource && !onAlwaysFalse) || (!bySource && !onAlwaysTrue) {
			continue
		}
		which := "WHEN MATCHED"
		if bySource {
			which = "WHEN NOT MATCHED BY SOURCE"
		}
		g.addHazard(out, Hazard{
			Type:        HazardUnqualifiedMutation,
			Severity:    SeverityHigh,
			SQLState:    "54000",
			Message:     "Pyx Gatekeeper: Unqualified bulk table mutation prohibited",
			Detail:      fmt.Sprintf("MERGE ... %s THEN %s on %q has a constant ON condition and no row filter, which would mutate or delete every record in the table.", which, action, table),
			Remediation: "Join on a selective ON condition or add WHEN ... AND <predicate> to the clause.",
			Table:       table,
		}, stmt)
		return
	}
}

// inspectCopy checks COPY for server-side PROGRAM and file targets and
// inspects a parenthesized COPY (query), which may be a data-modifying
// statement with RETURNING.
//
//	COPY [BINARY] table [(cols)] FROM { 'file' | PROGRAM 'cmd' | STDIN } ...
//	COPY { table [(cols)] | (query) } TO { 'file' | PROGRAM 'cmd' | STDOUT } ...
func (g *Gatekeeper) inspectCopy(tokens []Token, stmt Statement, out *[]Hazard) {
	i := 1
	if i < len(tokens) && isWord(tokens[i], "BINARY") {
		i++
	}
	if i < len(tokens) && tokens[i].Kind == TokLParen {
		end := skipBalancedParens(tokens, i)
		if end-1 > i+1 {
			g.inspectCTEBody(tokens[i+1:end-1], stmt, out, 0)
		}
		i = end
	}
	dir := -1
	for k := i; k < len(tokens); k++ {
		if tokens[k].Kind == TokLParen {
			k = skipBalancedParens(tokens, k) - 1
			continue
		}
		if isWord(tokens[k], "FROM") || isWord(tokens[k], "TO") {
			dir = k
			break
		}
	}
	if dir < 0 || dir+1 >= len(tokens) {
		return
	}
	verb := tokens[dir].Upper
	target := tokens[dir+1]
	switch {
	case isWord(target, "STDIN") || isWord(target, "STDOUT"):
		return
	case isWord(target, "PROGRAM"):
		g.addCopyHazard(out, g.copyProgram, Hazard{
			Type:        HazardCopyProgram,
			SQLState:    "42501",
			Message:     fmt.Sprintf("Pyx Gatekeeper: COPY ... %s PROGRAM prohibited", verb),
			Detail:      "COPY ... PROGRAM runs a shell command on the database server as the operating-system user that runs PostgreSQL.",
			Remediation: "Stream the data through the client with COPY ... FROM STDIN / TO STDOUT (psql \\copy).",
		}, stmt)
	default:
		g.addCopyHazard(out, g.copyServerFile, Hazard{
			Type:        HazardCopyServerFile,
			SQLState:    "42501",
			Message:     fmt.Sprintf("Pyx Gatekeeper: COPY ... %s a server-side file", verb),
			Detail:      "COPY with a file name reads or writes a file on the database server's file system, not the client's.",
			Remediation: "Stream the data through the client with COPY ... FROM STDIN / TO STDOUT (psql \\copy).",
		}, stmt)
	}
}

func (g *Gatekeeper) addCopyHazard(out *[]Hazard, action CopyAction, h Hazard, stmt Statement) {
	switch action {
	case CopyAllow:
		return
	case CopyWarn:
		h.Severity = SeverityWarning
	default:
		h.Severity = SeverityCritical
	}
	g.addHazard(out, h, stmt)
}

// findTopLevelWordCase is findTopLevelWord that also skips CASE ... END
// expressions, whose WHEN and THEN are not MERGE clause keywords.
func findTopLevelWordCase(tokens []Token, start int, upper string) int {
	depth, caseDepth := 0, 0
	for i := start; i < len(tokens); i++ {
		switch tokens[i].Kind {
		case TokLParen:
			depth++
		case TokRParen:
			if depth > 0 {
				depth--
			}
		case TokWord:
			if depth != 0 {
				continue
			}
			switch {
			case tokens[i].Upper == "CASE":
				caseDepth++
			case tokens[i].Upper == "END" && caseDepth > 0:
				caseDepth--
			case caseDepth == 0 && tokens[i].Upper == upper:
				return i
			}
		}
	}
	return -1
}

// isContradiction reports whether a predicate is unconditionally false or NULL
// (FALSE, NULL, NOT TRUE, 1=0, 'a'='b'), the mirror of isTautology.
func isContradiction(tokens []Token) bool {
	tokens = stripOuterParens(tokens)
	if len(tokens) == 0 {
		return false
	}
	if or := splitTopLevelKeyword(tokens, "OR"); len(or) > 1 {
		for _, b := range or {
			if !isContradiction(b) {
				return false
			}
		}
		return true
	}
	if and := splitTopLevelKeyword(tokens, "AND"); len(and) > 1 {
		for _, b := range and {
			if isContradiction(b) {
				return true
			}
		}
		return false
	}
	switch len(tokens) {
	case 1:
		return isWord(tokens[0], "FALSE") || isWord(tokens[0], "NULL")
	case 2:
		return isWord(tokens[0], "NOT") && isWord(tokens[1], "TRUE")
	case 3:
		if tokens[1].Kind == TokOp && constComparable(tokens[0], tokens[2]) {
			return !evalConstComparison(tokens[0], tokens[1].Raw, tokens[2])
		}
	}
	return false
}

func constComparable(a, b Token) bool {
	switch {
	case a.Kind == TokNumber && b.Kind == TokNumber:
		_, e1 := strconv.ParseFloat(a.Raw, 64)
		_, e2 := strconv.ParseFloat(b.Raw, 64)
		return e1 == nil && e2 == nil
	case a.Kind == TokString && b.Kind == TokString:
		return true
	}
	_, ok1 := parseBoolWord(a)
	_, ok2 := parseBoolWord(b)
	return ok1 && ok2
}
