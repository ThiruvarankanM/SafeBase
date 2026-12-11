package proxy

import (
	"context"
	"database/sql"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"go.uber.org/zap"

	"github.com/ThiruvarankanM/SafeBase/internal/approval"
)

// Runs a real MySQL 8 server and driver through the proxy, with the default caching_sha2_password login.
// Set SAFEBASE_TEST_MYSQL=root:pass@tcp(host:port)/db to enable it.
func TestMySQLProxyEndToEnd(t *testing.T) {
	dsn := os.Getenv("SAFEBASE_TEST_MYSQL")
	if dsn == "" {
		t.Skip("SAFEBASE_TEST_MYSQL not set")
	}
	root, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(root.Addr)
	dbPort, _ := strconv.Atoi(port)

	admin, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	for _, q := range []string{
		"DROP USER IF EXISTS 'sb'@'%'",
		"CREATE USER 'sb'@'%' IDENTIFIED WITH caching_sha2_password BY 'sb-pass'",
		"GRANT ALL ON " + root.DBName + ".* TO 'sb'@'%'",
		"FLUSH PRIVILEGES", // empties the login cache, so the first login takes the full path
	} {
		if _, err := admin.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	h := newTestHandler(t, "development", approval.StatusCanceled)
	h.cfg.Database.Host = host
	h.cfg.Database.MySQLPort = dbPort
	h.cfg.Proxy.Host = "127.0.0.1"
	h.cfg.Proxy.PostgresPort = freePort(t)
	h.cfg.Proxy.MySQLPort = freePort(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go NewServer(h.cfg, h, zap.NewNop()).Start(ctx)
	time.Sleep(200 * time.Millisecond)

	proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(h.cfg.Proxy.MySQLPort))
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr, cfg.DBName = "sb", "sb-pass", "tcp", proxyAddr, root.DBName

	// First login: full auth with the server's RSA key. Second: fast auth from the cache.
	for _, step := range []string{"full auth", "fast auth"} {
		db, err := sql.Open("mysql", cfg.FormatDSN())
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Ping(); err != nil {
			t.Fatalf("%s login through proxy: %v", step, err)
		}
		db.Close()
	}

	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	for _, q := range []string{
		"DROP TABLE IF EXISTS sb_it",
		"CREATE TABLE sb_it (id int, name varchar(20))",
		"INSERT INTO sb_it VALUES (1, 'a'), (2, NULL), (3, 'c')",
	} {
		if _, err := admin.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	rows, err := db.Query("SELECT id, name FROM sb_it ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var id int
		var name sql.NullString
		if err := rows.Scan(&id, &name); err != nil {
			t.Fatal(err)
		}
		got = append(got, strconv.Itoa(id)+":"+name.String)
	}
	rows.Close()
	if strings.Join(got, ",") != "1:a,2:,3:c" {
		t.Fatalf("text rows: %v", got)
	}

	var name string
	if err := db.QueryRow("SELECT name FROM sb_it WHERE id = ?", 3).Scan(&name); err != nil || name != "c" {
		t.Fatalf("prepared query: name=%q err=%v", name, err)
	}
	if err := db.QueryRow("SELECT name FROM sb_it WHERE id = 99").Scan(&name); err != sql.ErrNoRows {
		t.Fatalf("empty result: %v", err)
	}
	if _, err := db.Exec("UPDATE sb_it SET name = ? WHERE id = ?", "b", 2); err != nil {
		t.Fatalf("prepared update: %v", err)
	}

	for _, q := range []string{"DELETE FROM sb_it", "-- tidy\nDROP TABLE sb_it"} {
		_, err := db.Exec(q)
		if err == nil || !strings.Contains(err.Error(), "SafeBase") {
			t.Fatalf("%q should be blocked, got %v", q, err)
		}
	}

	var n int
	if err := db.QueryRow("SELECT count(*) FROM sb_it").Scan(&n); err != nil || n != 3 {
		t.Fatalf("connection unusable after block or rows lost: n=%d err=%v", n, err)
	}

	if _, err := exec.LookPath("mysql"); err == nil {
		out, err := exec.Command("mysql", "-h", "127.0.0.1", "-P", strconv.Itoa(h.cfg.Proxy.MySQLPort),
			"-u", "sb", "-psb-pass", root.DBName, "-N", "-e", "SELECT count(*) FROM sb_it").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "3") {
			t.Fatalf("mysql CLI through proxy: %v\n%s", err, out)
		}
	}
}
