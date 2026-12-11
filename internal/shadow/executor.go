// Package shadow implements dry-run execution against a shadow database.
// A destructive query is run inside a transaction that is always rolled back,
// so the shadow DB is never actually modified. The result tells you exactly
// how many rows would be affected before touching the real database.
package shadow

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ThiruvarankanM/SafeBase/internal/parser"
)

type Result struct {
	RowsAffected int64
	CommandTag   string // e.g. "DELETE 1234"
	Error        string
}

type Executor struct {
	connStr string
}

// NewExecutor takes a connection string like
// "host=localhost port=5432 user=admin password=secret dbname=shadow" or a postgres:// URL.
func NewExecutor(connStr string) *Executor {
	return &Executor{connStr: connStr}
}

// Run executes the query on the shadow DB in a transaction that is always
// rolled back. Returns the rows affected and command tag.
func (e *Executor) Run(ctx context.Context, c *parser.Classification) (*Result, error) {
	if !c.QueryType.IsWrite() {
		return &Result{CommandTag: "READ — no rows affected"}, nil
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	conn, err := pgx.Connect(ctx, e.connStr)
	if err != nil {
		return nil, fmt.Errorf("shadow connect: %w", err)
	}
	defer conn.Close(ctx)

	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("shadow begin: %w", err)
	}
	defer tx.Rollback(ctx)

	// The extended protocol allows one command, so a smuggled COMMIT cannot end the transaction
	res := tx.Conn().PgConn().ExecParams(ctx, c.SQL, nil, nil, nil, nil).Read()
	if res.Err != nil {
		return &Result{Error: res.Err.Error()}, nil
	}
	return &Result{RowsAffected: res.CommandTag.RowsAffected(), CommandTag: res.CommandTag.String()}, nil
}
