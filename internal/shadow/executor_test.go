package shadow

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ThiruvarankanM/SafeBase/internal/parser"
)

func TestShadowRunRollsBack(t *testing.T) {
	dsn := os.Getenv("SAFEBASE_TEST_PG")
	if dsn == "" {
		t.Skip("SAFEBASE_TEST_PG not set")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	for _, sql := range []string{
		"DROP TABLE IF EXISTS sb_shadow",
		"CREATE TABLE sb_shadow (id int)",
		"INSERT INTO sb_shadow SELECT generate_series(1, 5)",
	} {
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	defer conn.Exec(ctx, "DROP TABLE sb_shadow")

	c := parser.NewClassifier()
	e := NewExecutor(dsn)

	res, err := e.Run(ctx, c.Classify("DELETE FROM sb_shadow WHERE id > 2", false))
	if err != nil || res.RowsAffected != 3 {
		t.Fatalf("res=%+v err=%v", res, err)
	}

	res, err = e.Run(ctx, c.Classify("DELETE FROM sb_shadow; COMMIT", false))
	if err != nil || res.Error == "" {
		t.Fatalf("multi-statement should be refused, res=%+v err=%v", res, err)
	}

	var n int
	conn.QueryRow(ctx, "SELECT count(*) FROM sb_shadow").Scan(&n)
	if n != 5 {
		t.Fatalf("shadow table changed: %d rows", n)
	}
}
