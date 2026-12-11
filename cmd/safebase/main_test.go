package main

import (
	"bytes"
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
