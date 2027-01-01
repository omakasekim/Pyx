package gatekeeper

import (
	"regexp"
	"strings"
)

// copyDataRE matches the data psql reads from the script itself after COPY ...
// FROM STDIN or \copy ... FROM STDIN, as pg_dump writes it, up to the "\." line.
var copyDataRE = regexp.MustCompile(`(?ims)^([ \t]*(?:COPY\b[^;]*?\bFROM\s+STDIN\b[^\n;]*;|\\copy\b[^\n]*\bFROM\s+STDIN\b[^\n]*)[ \t]*\r?\n)(.*?)^\\\.[ \t]*\r?$`)

// withoutCopyData blanks inline COPY data, which is not SQL: one quote in it
// would hide every statement after it. Line numbers stay the same.
func withoutCopyData(script string) string {
	if !strings.Contains(script, `\.`) {
		return script
	}
	var sb strings.Builder
	last := 0
	for _, m := range copyDataRE.FindAllStringSubmatchIndex(script, -1) {
		sb.WriteString(script[last:m[3]])
		sb.WriteString(strings.Repeat("\n", strings.Count(script[m[4]:m[1]], "\n")))
		last = m[1]
	}
	sb.WriteString(script[last:])
	return sb.String()
}

// psqlCommand handles the psql meta-command at the start of s (a backslash
// outside any literal, which the server itself never accepts). It returns the
// bytes to skip and whether the command ends the statement before it.
func psqlCommand(s string) (length int, ends bool) {
	if strings.HasPrefix(s, `\;`) {
		return 2, true
	}
	length = strings.IndexAny(s, "\r\n")
	if length < 0 {
		length = len(s)
	}
	name := s[1:length]
	if i := strings.IndexAny(name, " \t"); i >= 0 {
		name = name[:i]
	}
	switch name {
	case "g", "gx", "gset", "gexec", "gdesc", "crosstabview", "watch":
		ends = true
	}
	return length, ends
}
