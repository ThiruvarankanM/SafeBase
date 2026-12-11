package parser

import (
	"regexp"
	"strings"
)

var (
	reSelect   = regexp.MustCompile(`(?i)^\s*SELECT\b`)
	reInsert   = regexp.MustCompile(`(?i)^\s*INSERT\b`)
	reUpdate   = regexp.MustCompile(`(?i)^\s*UPDATE\b`)
	reDelete   = regexp.MustCompile(`(?i)^\s*DELETE\b`)
	reDrop     = regexp.MustCompile(`(?i)^\s*DROP\b`)
	reTruncate = regexp.MustCompile(`(?i)^\s*TRUNCATE\b`)
	reAlter    = regexp.MustCompile(`(?i)^\s*ALTER\b`)
	reCreate   = regexp.MustCompile(`(?i)^\s*CREATE\b`)
	reGrant    = regexp.MustCompile(`(?i)^\s*GRANT\b`)
	reVacuum   = regexp.MustCompile(`(?i)^\s*(VACUUM|ANALYZE)\b`)
	reCall     = regexp.MustCompile(`(?i)^\s*CALL\b`)
	reDropView = regexp.MustCompile(`(?i)^\s*DROP\s+(MATERIALIZED\s+)?VIEW\b`)
	reRevoke   = regexp.MustCompile(`(?i)^\s*REVOKE\b`)

	reWhere       = regexp.MustCompile(`(?i)\bWHERE\b`)
	reAlterDrop   = regexp.MustCompile(`(?i)\bALTER\b.*\bDROP\b`)
	reDropColumn  = regexp.MustCompile(`(?i)\bDROP\s+COLUMN\b`)
	reDropTable   = regexp.MustCompile(`(?i)\bDROP\s+TABLE\b`)
	reDropDB      = regexp.MustCompile(`(?i)\bDROP\s+DATABASE\b`)
	reDropSchema  = regexp.MustCompile(`(?i)\bDROP\s+SCHEMA\b`)
	reFrom        = regexp.MustCompile(`(?i)\bFROM\s+([a-zA-Z_][a-zA-Z0-9_]*)`)
	reInto        = regexp.MustCompile(`(?i)\bINTO\s+([a-zA-Z_][a-zA-Z0-9_]*)`)
	reUpdateTable = regexp.MustCompile(`(?i)UPDATE\s+([a-zA-Z_][a-zA-Z0-9_]*)`)
	reDropTbl     = regexp.MustCompile(`(?i)DROP\s+(?:TABLE|DATABASE|SCHEMA)\s+(?:IF\s+EXISTS\s+)?([a-zA-Z_][a-zA-Z0-9_]*)`)
	reTruncTbl    = regexp.MustCompile(`(?i)TRUNCATE\s+(?:TABLE\s+)?([a-zA-Z_][a-zA-Z0-9_]*)`)
)

type Classifier struct{}

func NewClassifier() *Classifier {
	return &Classifier{}
}

// Classify returns the riskiest statement found in sql. Comments, string
// literals, multiple statements and data-modifying CTEs are all accounted for.
func (c *Classifier) Classify(sql string, isAIAgent bool) *Classification {
	sql = strings.TrimSpace(sql)
	var worst *Classification
	var tables []string
	seen := map[string]bool{}

	for _, backslashEscapes := range []bool{false, true} {
		for _, stmt := range splitStatements(stripSQL(sql, backslashEscapes)) {
			for _, part := range statementParts(stmt) {
				r := classifyStatement(part, isAIAgent)
				for _, t := range r.TableNames {
					if !seen[t] {
						seen[t] = true
						tables = append(tables, t)
					}
				}
				if worst == nil || r.Risk > worst.Risk ||
					r.Risk == worst.Risk && r.QueryType.IsWrite() && !worst.QueryType.IsWrite() {
					worst = r
				}
			}
		}
	}

	if worst == nil {
		return &Classification{Risk: RiskLow, QueryType: QueryOther, SQL: sql, IsAIAgent: isAIAgent}
	}
	worst.SQL = sql
	worst.TableNames = tables
	return worst
}

func classifyStatement(stmt string, isAIAgent bool) *Classification {
	qtype := detectQueryType(stmt)
	hasWhere := reWhere.MatchString(blankParens(stmt))
	result := &Classification{
		QueryType:  qtype,
		TableNames: extractTables(stmt, qtype),
		HasWhere:   hasWhere,
		IsAIAgent:  isAIAgent,
	}
	result.Risk, result.Reason = assessRisk(stmt, qtype, hasWhere, isAIAgent)
	return result
}

func detectQueryType(sql string) QueryType {
	switch {
	case reSelect.MatchString(sql):
		return QuerySelect
	case reInsert.MatchString(sql):
		return QueryInsert
	case reUpdate.MatchString(sql):
		return QueryUpdate
	case reDelete.MatchString(sql):
		return QueryDelete
	case reDrop.MatchString(sql):
		return QueryDrop
	case reTruncate.MatchString(sql):
		return QueryTruncate
	case reAlter.MatchString(sql):
		return QueryAlter
	case reCreate.MatchString(sql):
		return QueryCreate
	case reGrant.MatchString(sql):
		return QueryGrant
	case reRevoke.MatchString(sql):
		return QueryRevoke
	default:
		return QueryOther
	}
}

func assessRisk(sql string, qtype QueryType, hasWhere bool, isAIAgent bool) (RiskLevel, string) {
	// DROP DATABASE / DROP SCHEMA — always critical
	if reDropDB.MatchString(sql) || reDropSchema.MatchString(sql) {
		return RiskCritical, "DROP DATABASE or DROP SCHEMA detected — irreversible"
	}

	// DROP TABLE — always critical
	if reDropTable.MatchString(sql) {
		return RiskCritical, "DROP TABLE detected — table will be permanently removed"
	}

	// DROP VIEW / MATERIALIZED VIEW — medium: the view goes, the table stays
	if reDropView.MatchString(sql) {
		return RiskMedium, "DROP VIEW detected — the view is removed; the table it reads from is kept"
	}

	// TRUNCATE — always critical
	if qtype == QueryTruncate {
		return RiskCritical, "TRUNCATE removes all rows with no WHERE clause possible"
	}

	// ALTER DROP COLUMN — critical
	if reAlterDrop.MatchString(sql) || reDropColumn.MatchString(sql) {
		return RiskCritical, "ALTER DROP COLUMN detected — column data will be lost"
	}

	// DELETE without WHERE — critical
	if qtype == QueryDelete && !hasWhere {
		return RiskCritical, "DELETE without WHERE clause — will delete all rows in table"
	}

	// AI agents escalate risk for any write
	if isAIAgent {
		switch qtype {
		case QueryDelete:
			return RiskCritical, "DELETE by AI agent requires human approval"
		case QueryUpdate:
			return RiskMedium, "UPDATE by AI agent — requires confirmation"
		case QueryInsert:
			return RiskMedium, "INSERT by AI agent — requires confirmation"
		case QueryDrop, QueryTruncate, QueryAlter:
			return RiskCritical, "Destructive DDL by AI agent — blocked"
		}
	}

	// DELETE with WHERE — medium
	if qtype == QueryDelete && hasWhere {
		return RiskMedium, "DELETE with WHERE — will remove matching rows"
	}

	// UPDATE without WHERE — critical
	if qtype == QueryUpdate && !hasWhere {
		return RiskCritical, "UPDATE without WHERE clause — will update all rows"
	}

	// UPDATE with WHERE — medium
	if qtype == QueryUpdate && hasWhere {
		return RiskMedium, "UPDATE with WHERE clause"
	}

	// GRANT / REVOKE — medium
	if qtype == QueryGrant || qtype == QueryRevoke {
		return RiskMedium, "Permission change detected — who can read or write the table changes, and it stays changed until revoked"
	}

	// VACUUM / ANALYZE — maintenance, no rows change, but the table is locked
	if reVacuum.MatchString(sql) {
		return RiskLow, "VACUUM or ANALYZE — maintenance that rewrites table files and locks the table while it runs; no rows change"
	}

	// CALL — the procedure body is not visible here
	if reCall.MatchString(sql) {
		return RiskMedium, "CALL runs a stored procedure — this tool cannot see what the procedure changes"
	}

	// DROP INDEX / DROP VIEW (not table) — medium
	if qtype == QueryDrop {
		return RiskMedium, "DROP statement detected"
	}

	// ALTER without DROP — medium
	if qtype == QueryAlter {
		return RiskMedium, "Schema change detected"
	}

	if qtype == QuerySelect {
		return RiskLow, "Read-only query"
	}
	if qtype == QueryInsert || qtype == QueryCreate {
		return RiskLow, "Safe write — adds data without changing existing rows"
	}
	return RiskLow, "Statement this classifier does not know — read it before running"
}

func extractTables(sql string, qtype QueryType) []string {
	seen := map[string]bool{}
	var tables []string

	add := func(matches [][]string) {
		for _, m := range matches {
			if len(m) > 1 && !seen[m[1]] {
				seen[m[1]] = true
				tables = append(tables, m[1])
			}
		}
	}

	switch qtype {
	case QuerySelect, QueryDelete:
		add(reFrom.FindAllStringSubmatch(sql, -1))
	case QueryInsert:
		add(reInto.FindAllStringSubmatch(sql, -1))
	case QueryUpdate:
		add(reUpdateTable.FindAllStringSubmatch(sql, -1))
	case QueryDrop:
		add(reDropTbl.FindAllStringSubmatch(sql, -1))
	case QueryTruncate:
		add(reTruncTbl.FindAllStringSubmatch(sql, -1))
	}

	return tables
}
