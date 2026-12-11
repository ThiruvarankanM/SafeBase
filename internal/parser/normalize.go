package parser

import (
	"regexp"
	"strings"
)

var (
	reWith      = regexp.MustCompile(`(?i)^\s*WITH\b`)
	reMainStmt  = regexp.MustCompile(`(?i)^(SELECT|INSERT|UPDATE|DELETE)\b`)
	reNestedDML = regexp.MustCompile(`(?i)\(\s*(DELETE|UPDATE|INSERT)\b`)
	reDollarTag = regexp.MustCompile(`^\$([A-Za-z_][A-Za-z0-9_]*)?\$`)
)

// stripSQL blanks out comments and the contents of string literals so that
// keywords and semicolons inside them are ignored. backslashEscapes selects
// MySQL-style strings, where \' does not end the literal.
func stripSQL(sql string, backslashEscapes bool) string {
	var b strings.Builder
	for i := 0; i < len(sql); {
		switch {
		case strings.HasPrefix(sql[i:], "--") || sql[i] == '#' && backslashEscapes:
			end := strings.IndexByte(sql[i:], '\n')
			if end < 0 {
				return b.String()
			}
			b.WriteByte(' ')
			i += end
		case strings.HasPrefix(sql[i:], "/*"):
			i = skipBlockComment(sql, i)
			b.WriteByte(' ')
		case sql[i] == '\'':
			i = skipQuoted(sql, i, backslashEscapes)
			b.WriteString("''")
		case sql[i] == '$' && (i == 0 || !isIdentChar(sql[i-1])):
			tag := reDollarTag.FindString(sql[i:])
			if tag == "" {
				b.WriteByte('$')
				i++
				continue
			}
			end := strings.Index(sql[i+len(tag):], tag)
			if end < 0 {
				return b.String() + "''"
			}
			b.WriteString("''")
			i += len(tag) + end + len(tag)
		default:
			b.WriteByte(sql[i])
			i++
		}
	}
	return b.String()
}

func skipBlockComment(sql string, i int) int {
	depth := 0
	for i < len(sql) {
		switch {
		case strings.HasPrefix(sql[i:], "/*"):
			depth++
			i += 2
		case strings.HasPrefix(sql[i:], "*/"):
			depth--
			i += 2
			if depth == 0 {
				return i
			}
		default:
			i++
		}
	}
	return i
}

func skipQuoted(sql string, i int, backslashEscapes bool) int {
	for i++; i < len(sql); i++ {
		switch {
		case backslashEscapes && sql[i] == '\\':
			i++
		case sql[i] == '\'' && i+1 < len(sql) && sql[i+1] == '\'':
			i++
		case sql[i] == '\'':
			return i + 1
		}
	}
	return i
}

func isIdentChar(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func splitStatements(sql string) []string {
	var out []string
	for _, s := range strings.Split(sql, ";") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// statementParts returns the statement itself plus every data-modifying
// CTE body inside it, e.g. the DELETE in WITH d AS (DELETE ...) SELECT ...
func statementParts(stmt string) []string {
	parts := []string{mainStatement(stmt)}
	for _, loc := range reNestedDML.FindAllStringSubmatchIndex(stmt, -1) {
		start := loc[2]
		parts = append(parts, stmt[start:closingParen(stmt, start)])
	}
	return parts
}

// mainStatement skips a leading WITH clause and returns the statement it feeds.
func mainStatement(stmt string) string {
	if !reWith.MatchString(stmt) {
		return stmt
	}
	depth := 0
	for i := 0; i < len(stmt); i++ {
		switch stmt[i] {
		case '(':
			depth++
		case ')':
			depth--
		default:
			if depth == 0 && (i == 0 || !isIdentChar(stmt[i-1])) && reMainStmt.MatchString(stmt[i:]) {
				return stmt[i:]
			}
		}
	}
	return stmt
}

// closingParen returns the index of the ')' that closes the group containing start.
func closingParen(s string, start int) int {
	depth := 0
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return len(s)
}

// blankParens hides everything inside parentheses, so a WHERE in a subquery
// does not count as the outer statement's WHERE.
func blankParens(s string) string {
	b := []byte(s)
	depth := 0
	for i, c := range b {
		switch {
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth > 0:
			b[i] = ' '
		}
	}
	return string(b)
}

// Statements splits a script on semicolons that are not inside comments or strings.
func Statements(sql string) []string {
	var out []string
	start := 0
	add := func(end int) {
		if s := strings.TrimSpace(sql[start:end]); s != "" && strings.TrimSpace(stripSQL(s, false)) != "" {
			out = append(out, s)
		}
		start = end + 1
	}
	for i := 0; i < len(sql); {
		switch {
		case strings.HasPrefix(sql[i:], "--"):
			end := strings.IndexByte(sql[i:], '\n')
			if end < 0 {
				i = len(sql)
			} else {
				i += end
			}
		case strings.HasPrefix(sql[i:], "/*"):
			i = skipBlockComment(sql, i)
		case sql[i] == '\'':
			i = skipQuoted(sql, i, false)
		case sql[i] == '$' && (i == 0 || !isIdentChar(sql[i-1])):
			tag := reDollarTag.FindString(sql[i:])
			if tag == "" {
				i++
				continue
			}
			end := strings.Index(sql[i+len(tag):], tag)
			if end < 0 {
				i = len(sql)
			} else {
				i += len(tag) + end + len(tag)
			}
		case sql[i] == ';':
			add(i)
			i++
		default:
			i++
		}
	}
	if start < len(sql) {
		add(len(sql))
	}
	return out
}
