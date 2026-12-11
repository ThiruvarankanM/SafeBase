package parser

import "testing"

// Queries that try to hide a dangerous statement from the classifier.
func TestClassifier_Bypasses(t *testing.T) {
	c := NewClassifier()

	tests := []struct {
		name     string
		sql      string
		wantRisk RiskLevel
		wantType QueryType
	}{
		{"WHERE hidden in line comment", "DELETE FROM users -- WHERE id = 1", RiskCritical, QueryDelete},
		{"WHERE hidden in block comment", "DELETE FROM users /* WHERE id = 1 */", RiskCritical, QueryDelete},
		{"WHERE hidden in string", "UPDATE users SET note = 'WHERE'", RiskCritical, QueryUpdate},
		{"WHERE hidden in dollar quote", "UPDATE users SET note = $$ WHERE $$", RiskCritical, QueryUpdate},
		{"second statement", "SELECT 1; DELETE FROM users", RiskCritical, QueryDelete},
		{"leading comment", "-- cleanup\nDELETE FROM users", RiskCritical, QueryDelete},
		{"delete inside CTE", "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d", RiskCritical, QueryDelete},
		{"guarded delete inside CTE", "WITH d AS (DELETE FROM users WHERE id = 1 RETURNING *) SELECT * FROM d", RiskMedium, QueryDelete},
		{"semicolon in string stays one statement", "SELECT * FROM t WHERE name = 'a; DROP TABLE t'", RiskLow, QuerySelect},
		{"plain CTE read", "WITH x AS (SELECT 1) SELECT * FROM x", RiskLow, QuerySelect},
		{"MySQL backslash quote hides statement", `SELECT 'a\''; DELETE FROM users; -- '`, RiskCritical, QueryDelete},
		{"nested block comment", "/* a /* b */ WHERE */ DELETE FROM users", RiskCritical, QueryDelete},
		{"WHERE only in subquery", "DELETE FROM users USING (SELECT id FROM t WHERE x = 1) s", RiskCritical, QueryDelete},
		{"bind parameter is not a dollar quote", "UPDATE users SET name = $1 WHERE id = $2", RiskMedium, QueryUpdate},
		{"SELECT FOR UPDATE stays a read", "SELECT * FROM jobs WHERE id = 1 FOR UPDATE", RiskLow, QuerySelect},
		{"upsert stays a safe insert", "INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET n = 2", RiskLow, QueryInsert},
		{"comment only", "-- nothing here", RiskLow, QueryOther},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := c.Classify(tt.sql, false)
			if got.Risk != tt.wantRisk || got.QueryType != tt.wantType {
				t.Errorf("Classify(%q) = %s %s, want %s %s", tt.sql, got.Risk, got.QueryType, tt.wantRisk, tt.wantType)
			}
		})
	}
}
