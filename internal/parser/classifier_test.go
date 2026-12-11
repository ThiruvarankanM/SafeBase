package parser

import (
	"strings"
	"testing"
)

func TestClassifier_RiskLevels(t *testing.T) {
	c := NewClassifier()

	tests := []struct {
		name      string
		sql       string
		isAIAgent bool
		wantRisk  RiskLevel
		wantType  QueryType
	}{
		// LOW risk
		{
			name:     "simple SELECT",
			sql:      "SELECT * FROM users",
			wantRisk: RiskLow,
			wantType: QuerySelect,
		},
		{
			name:     "SELECT with WHERE",
			sql:      "SELECT id, email FROM users WHERE id = 1",
			wantRisk: RiskLow,
			wantType: QuerySelect,
		},
		{
			name:     "INSERT",
			sql:      "INSERT INTO users (name, email) VALUES ('Alice', 'alice@example.com')",
			wantRisk: RiskLow,
			wantType: QueryInsert,
		},
		{
			name:     "CREATE TABLE",
			sql:      "CREATE TABLE sessions (id SERIAL PRIMARY KEY, user_id INT)",
			wantRisk: RiskLow,
			wantType: QueryCreate,
		},

		// MEDIUM risk
		{
			name:     "DELETE with WHERE",
			sql:      "DELETE FROM orders WHERE status = 'pending'",
			wantRisk: RiskMedium,
			wantType: QueryDelete,
		},
		{
			name:     "UPDATE with WHERE",
			sql:      "UPDATE users SET name = 'Bob' WHERE id = 5",
			wantRisk: RiskMedium,
			wantType: QueryUpdate,
		},
		{
			name:     "GRANT",
			sql:      "GRANT SELECT ON users TO readonly_user",
			wantRisk: RiskMedium,
			wantType: QueryGrant,
		},
		{
			name:     "REVOKE",
			sql:      "REVOKE INSERT ON orders FROM app_user",
			wantRisk: RiskMedium,
			wantType: QueryRevoke,
		},

		// CRITICAL risk
		{
			name:     "DROP TABLE",
			sql:      "DROP TABLE users",
			wantRisk: RiskCritical,
			wantType: QueryDrop,
		},
		{
			name:     "DROP TABLE IF EXISTS",
			sql:      "DROP TABLE IF EXISTS sessions",
			wantRisk: RiskCritical,
			wantType: QueryDrop,
		},
		{
			name:     "DROP DATABASE",
			sql:      "DROP DATABASE production",
			wantRisk: RiskCritical,
			wantType: QueryDrop,
		},
		{
			name:     "DROP SCHEMA",
			sql:      "DROP SCHEMA public CASCADE",
			wantRisk: RiskCritical,
			wantType: QueryDrop,
		},
		{
			name:     "TRUNCATE TABLE",
			sql:      "TRUNCATE TABLE orders",
			wantRisk: RiskCritical,
			wantType: QueryTruncate,
		},
		{
			name:     "TRUNCATE without TABLE keyword",
			sql:      "TRUNCATE users",
			wantRisk: RiskCritical,
			wantType: QueryTruncate,
		},
		{
			name:     "DELETE without WHERE",
			sql:      "DELETE FROM users",
			wantRisk: RiskCritical,
			wantType: QueryDelete,
		},
		{
			name:     "UPDATE without WHERE",
			sql:      "UPDATE users SET active = false",
			wantRisk: RiskCritical,
			wantType: QueryUpdate,
		},
		{
			name:     "ALTER DROP COLUMN",
			sql:      "ALTER TABLE users DROP COLUMN ssn",
			wantRisk: RiskCritical,
			wantType: QueryAlter,
		},

		// AI agent escalations
		{
			name:      "AI agent DELETE with WHERE becomes CRITICAL",
			sql:       "DELETE FROM orders WHERE id = 1",
			isAIAgent: true,
			wantRisk:  RiskCritical,
			wantType:  QueryDelete,
		},
		{
			name:      "AI agent UPDATE becomes MEDIUM",
			sql:       "UPDATE users SET name = 'x' WHERE id = 1",
			isAIAgent: true,
			wantRisk:  RiskMedium,
			wantType:  QueryUpdate,
		},
		{
			name:      "AI agent INSERT becomes MEDIUM",
			sql:       "INSERT INTO logs (msg) VALUES ('test')",
			isAIAgent: true,
			wantRisk:  RiskMedium,
			wantType:  QueryInsert,
		},
		{
			name:      "AI agent DROP is always CRITICAL",
			sql:       "DROP TABLE logs",
			isAIAgent: true,
			wantRisk:  RiskCritical,
			wantType:  QueryDrop,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := c.Classify(tt.sql, tt.isAIAgent)

			if result.Risk != tt.wantRisk {
				t.Errorf("risk = %s, want %s (reason: %s)", result.Risk, tt.wantRisk, result.Reason)
			}
			if result.QueryType != tt.wantType {
				t.Errorf("query type = %s, want %s", result.QueryType, tt.wantType)
			}
		})
	}
}

func TestClassifier_TableExtraction(t *testing.T) {
	c := NewClassifier()

	tests := []struct {
		sql        string
		wantTables []string
	}{
		{
			sql:        "SELECT * FROM users",
			wantTables: []string{"users"},
		},
		{
			sql:        "DELETE FROM orders WHERE id = 1",
			wantTables: []string{"orders"},
		},
		{
			sql:        "UPDATE products SET price = 10 WHERE id = 1",
			wantTables: []string{"products"},
		},
		{
			sql:        "INSERT INTO sessions (user_id) VALUES (1)",
			wantTables: []string{"sessions"},
		},
		{
			sql:        "DROP TABLE accounts",
			wantTables: []string{"accounts"},
		},
		{
			sql:        "TRUNCATE TABLE events",
			wantTables: []string{"events"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.sql, func(t *testing.T) {
			result := c.Classify(tt.sql, false)
			if len(result.TableNames) != len(tt.wantTables) {
				t.Errorf("tables = %v, want %v", result.TableNames, tt.wantTables)
				return
			}
			for i, tbl := range tt.wantTables {
				if result.TableNames[i] != tbl {
					t.Errorf("table[%d] = %s, want %s", i, result.TableNames[i], tbl)
				}
			}
		})
	}
}

func TestClassifier_WhereDetection(t *testing.T) {
	c := NewClassifier()

	withWhere := c.Classify("DELETE FROM users WHERE id = 1", false)
	if !withWhere.HasWhere {
		t.Error("expected HasWhere = true for DELETE with WHERE")
	}

	withoutWhere := c.Classify("DELETE FROM users", false)
	if withoutWhere.HasWhere {
		t.Error("expected HasWhere = false for DELETE without WHERE")
	}
}

func TestClassifier_EmptySQL(t *testing.T) {
	c := NewClassifier()
	result := c.Classify("", false)
	if result.Risk != RiskLow {
		t.Errorf("empty SQL should be LOW risk, got %s", result.Risk)
	}
}

func TestClassifier_CaseInsensitive(t *testing.T) {
	c := NewClassifier()

	lower := c.Classify("drop table users", false)
	upper := c.Classify("DROP TABLE users", false)
	mixed := c.Classify("Drop Table users", false)

	if lower.Risk != RiskCritical || upper.Risk != RiskCritical || mixed.Risk != RiskCritical {
		t.Error("classifier must be case-insensitive")
	}
}

// The reason is what a person reads before approving a statement, so it has to
// name what happens. "Safe write — adds data without changing existing rows" on
// a VACUUM or a CALL says the opposite of the truth (ThiruvarankanM/SafeBase#8).
func TestClassifier_ReasonsSayWhatHappens(t *testing.T) {
	tests := []struct {
		name string
		sql  string
		want string
	}{
		{"VACUUM is maintenance, not a write", "VACUUM ANALYZE orders", "maintenance"},
		{"CALL runs a procedure nobody can see", "CALL refund_order(42)", "procedure"},
		{"GRANT changes who can reach the table", "GRANT SELECT ON orders TO analyst", "permission"},
		{"DROP VIEW is not a table drop", "DROP VIEW daily_totals", "view"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := NewClassifier().Classify(tt.sql, false)
			if !strings.Contains(strings.ToLower(result.Reason), tt.want) {
				t.Errorf("reason %q does not mention %q", result.Reason, tt.want)
			}
		})
	}
}
