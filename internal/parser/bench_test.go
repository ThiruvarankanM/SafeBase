package parser

import "testing"

func BenchmarkClassify(b *testing.B) {
	c := NewClassifier()
	queries := map[string]string{
		"select": "SELECT id, name, email FROM users WHERE id = 42",
		"delete": "DELETE FROM sessions WHERE expires_at < now()",
		"drop":   "/* cleanup */ SELECT 1; DROP TABLE users",
	}
	for name, sql := range queries {
		b.Run(name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				c.Classify(sql, false)
			}
		})
	}
}
