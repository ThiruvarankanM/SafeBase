package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestCheckArgs(t *testing.T) {
	var out bytes.Buffer
	code := check([]string{"SELECT 1", "DELETE FROM users WHERE id = 1"}, nil, &out)
	if code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "LOW") || !strings.Contains(out.String(), "MEDIUM") {
		t.Fatalf("output:\n%s", out.String())
	}
}

func TestCheckStdinCritical(t *testing.T) {
	var out bytes.Buffer
	migration := "ALTER TABLE users ADD COLUMN age int;\n-- tidy up\nDROP TABLE old_users;\n"
	if code := check(nil, strings.NewReader(migration), &out); code != 1 {
		t.Fatalf("exit = %d, want 1\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "CRITICAL") {
		t.Fatalf("output:\n%s", out.String())
	}
}

func TestCheckAgentFlag(t *testing.T) {
	var out bytes.Buffer
	if code := check([]string{"--agent", "DELETE FROM users WHERE id = 1"}, nil, &out); code != 1 {
		t.Fatalf("AI agent DELETE should be critical, exit = %d\n%s", code, out.String())
	}
}

func TestCheckFiles(t *testing.T) {
	dir := t.TempDir()
	safe := dir + "/001_add.sql"
	bad := dir + "/002_drop.sql"
	os.WriteFile(safe, []byte("ALTER TABLE users ADD COLUMN age int;\nINSERT INTO users (id) VALUES (1);\n"), 0o644)
	os.WriteFile(bad, []byte("UPDATE users SET age = 1 WHERE id = 1;\nDROP TABLE old_users;\n"), 0o644)

	var out bytes.Buffer
	if code := check([]string{safe}, nil, &out); code != 0 {
		t.Fatalf("safe file exit = %d\n%s", code, out.String())
	}
	out.Reset()
	if code := check([]string{safe, bad}, nil, &out); code != 1 {
		t.Fatalf("exit = %d, want 1\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), bad) || strings.Count(out.String(), "\n          ") != 4 {
		t.Fatalf("want a header per file and 4 rated statements:\n%s", out.String())
	}
}
