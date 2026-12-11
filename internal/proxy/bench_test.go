package proxy

import (
	"context"
	"net"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/ThiruvarankanM/SafeBase/internal/approval"
)

// Compares query latency straight to Postgres and through the proxy.
// Set SAFEBASE_TEST_PG to run it: go test ./internal/proxy -run x -bench Proxy
func BenchmarkPostgresProxy(b *testing.B) {
	dsn := os.Getenv("SAFEBASE_TEST_PG")
	if dsn == "" {
		b.Skip("SAFEBASE_TEST_PG not set")
	}
	u, _ := url.Parse(dsn)
	dbPort, _ := strconv.Atoi(u.Port())

	t := &testing.T{}
	h := newTestHandler(t, "development", approval.StatusCanceled)
	h.log = zap.NewNop()
	h.cfg.Database.Host = u.Hostname()
	h.cfg.Database.PostgresPort = dbPort
	h.cfg.Proxy.Host = "127.0.0.1"
	h.cfg.Proxy.PostgresPort = freePort(t)
	h.cfg.Proxy.MySQLPort = freePort(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go NewServer(h.cfg, h, zap.NewNop()).Start(ctx)
	time.Sleep(200 * time.Millisecond)

	viaProxy := *u
	viaProxy.Host = net.JoinHostPort("127.0.0.1", strconv.Itoa(h.cfg.Proxy.PostgresPort))

	for _, target := range []struct{ name, dsn string }{{"direct", u.String()}, {"proxy", viaProxy.String()}} {
		conn, err := pgx.Connect(ctx, target.dsn)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(target.name+"/simple", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, err := conn.Exec(ctx, "SELECT 1"); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(target.name+"/params", func(b *testing.B) {
			var n int
			for i := 0; i < b.N; i++ {
				if err := conn.QueryRow(ctx, "SELECT $1::int + 1", i).Scan(&n); err != nil {
					b.Fatal(err)
				}
			}
		})
		conn.Close(ctx)
	}
}
