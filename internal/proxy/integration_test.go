package proxy

import (
	"context"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/ThiruvarankanM/SafeBase/internal/approval"
)

// Runs a real Postgres driver through the proxy.
// Set SAFEBASE_TEST_PG=postgres://user:pass@host:port/db to enable it.
func TestPostgresProxyEndToEnd(t *testing.T) {
	dsn := os.Getenv("SAFEBASE_TEST_PG")
	if dsn == "" {
		t.Skip("SAFEBASE_TEST_PG not set")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbPort, _ := strconv.Atoi(u.Port())

	h := newTestHandler(t, "development", approval.StatusCanceled)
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
	conn, err := pgx.Connect(ctx, viaProxy.String())
	if err != nil {
		t.Fatalf("connect through proxy: %v", err)
	}
	defer conn.Close(ctx)

	mustExec(t, conn, "CREATE TEMP TABLE sb_it (id int, name text)")
	mustExec(t, conn, "INSERT INTO sb_it VALUES (1, 'a'), (2, 'b')")

	var name string
	if err := conn.QueryRow(ctx, "SELECT name FROM sb_it WHERE id = $1", 2).Scan(&name); err != nil || name != "b" {
		t.Fatalf("parameterized query: name=%q err=%v", name, err)
	}

	for _, sql := range []string{"DELETE FROM sb_it", "-- tidy\nDROP TABLE sb_it"} {
		_, err := conn.Exec(ctx, sql)
		if err == nil || !strings.Contains(err.Error(), "SafeBase") {
			t.Fatalf("%q should be blocked, got %v", sql, err)
		}
	}

	var n int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM sb_it").Scan(&n); err != nil || n != 2 {
		t.Fatalf("connection unusable after block or rows lost: n=%d err=%v", n, err)
	}
}

func mustExec(t *testing.T, conn *pgx.Conn, sql string) {
	t.Helper()
	if _, err := conn.Exec(context.Background(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
