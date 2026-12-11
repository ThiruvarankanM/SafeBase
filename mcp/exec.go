package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ThiruvarankanM/SafeBase/internal/config"
)

const maxRows = 100

// execute runs sql that SafeBase already allowed and renders the results as text.
func execute(ctx context.Context, db config.DatabaseConfig, database, sql string) (string, error) {
	cc, err := pgx.ParseConfig("")
	if err != nil {
		return "", err
	}
	cc.Host = db.Host
	cc.Port = uint16(db.PostgresPort)
	cc.User = db.User
	cc.Password = db.Password
	cc.Database = db.Name
	if database != "" {
		cc.Database = database
	}

	conn, err := pgx.ConnectConfig(ctx, cc)
	if err != nil {
		return "", fmt.Errorf("connect to database: %w", err)
	}
	defer conn.Close(ctx)

	results, err := conn.PgConn().Exec(ctx, sql).ReadAll()
	if err != nil {
		return "", err
	}

	var out strings.Builder
	for _, r := range results {
		if len(r.FieldDescriptions) == 0 {
			fmt.Fprintln(&out, r.CommandTag.String())
			continue
		}
		var cols []string
		for _, f := range r.FieldDescriptions {
			cols = append(cols, f.Name)
		}
		fmt.Fprintln(&out, strings.Join(cols, " | "))
		for i, row := range r.Rows {
			if i == maxRows {
				fmt.Fprintf(&out, "... %d more rows\n", len(r.Rows)-maxRows)
				break
			}
			vals := make([]string, len(row))
			for j, v := range row {
				if v == nil {
					vals[j] = "NULL"
				} else {
					vals[j] = string(v)
				}
			}
			fmt.Fprintln(&out, strings.Join(vals, " | "))
		}
		fmt.Fprintf(&out, "(%s)\n", r.CommandTag.String())
	}
	return out.String(), nil
}
