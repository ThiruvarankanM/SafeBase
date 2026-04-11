package config

import (
	"os"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	content := `
proxy:
  host: "127.0.0.1"
  postgres_port: 5433
  mysql_port: 3307

database:
  host: "localhost"
  postgres_port: 5432
  name: "testdb"
  user: "admin"
  password: "secret"

risk:
  low: allow
  medium: notify
  critical: block

approval:
  timeout_seconds: 30

environment: production

environments:
  production:
    extra_confirmation: true
  development:
    extra_confirmation: false

auth:
  jwt_secret: "my-secret"
  token_expiry_hours: 12
`
	f, err := os.CreateTemp("", "safebase-test-*.yml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	f.WriteString(content)
	f.Close()

	cfg, err := Load(f.Name())
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Proxy.Host != "127.0.0.1" {
		t.Errorf("Proxy.Host = %s, want 127.0.0.1", cfg.Proxy.Host)
	}
	if cfg.Proxy.PostgresPort != 5433 {
		t.Errorf("Proxy.PostgresPort = %d, want 5433", cfg.Proxy.PostgresPort)
	}
	if cfg.Database.Name != "testdb" {
		t.Errorf("Database.Name = %s, want testdb", cfg.Database.Name)
	}
	if cfg.Approval.TimeoutSeconds != 30 {
		t.Errorf("Approval.TimeoutSeconds = %d, want 30", cfg.Approval.TimeoutSeconds)
	}
	if cfg.Environment != "production" {
		t.Errorf("Environment = %s, want production", cfg.Environment)
	}
	if cfg.Auth.JWTSecret != "my-secret" {
		t.Errorf("Auth.JWTSecret = %s, want my-secret", cfg.Auth.JWTSecret)
	}
	if cfg.Auth.TokenExpiryHours != 12 {
		t.Errorf("Auth.TokenExpiryHours = %d, want 12", cfg.Auth.TokenExpiryHours)
	}
}

func TestDefaults(t *testing.T) {
	content := "environment: development\n"

	f, err := os.CreateTemp("", "safebase-defaults-*.yml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	f.WriteString(content)
	f.Close()

	cfg, err := Load(f.Name())
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Proxy.Host != "0.0.0.0" {
		t.Errorf("default Proxy.Host = %s, want 0.0.0.0", cfg.Proxy.Host)
	}
	if cfg.Proxy.PostgresPort != 5433 {
		t.Errorf("default Proxy.PostgresPort = %d, want 5433", cfg.Proxy.PostgresPort)
	}
	if cfg.Proxy.MySQLPort != 3307 {
		t.Errorf("default Proxy.MySQLPort = %d, want 3307", cfg.Proxy.MySQLPort)
	}
	if cfg.Approval.TimeoutSeconds != 60 {
		t.Errorf("default Approval.TimeoutSeconds = %d, want 60", cfg.Approval.TimeoutSeconds)
	}
	if cfg.Auth.TokenExpiryHours != 24 {
		t.Errorf("default Auth.TokenExpiryHours = %d, want 24", cfg.Auth.TokenExpiryHours)
	}
}

func TestIsProduction(t *testing.T) {
	cfg := &Config{Environment: "production"}
	if !cfg.IsProduction() {
		t.Error("expected IsProduction() = true")
	}

	cfg.Environment = "development"
	if cfg.IsProduction() {
		t.Error("expected IsProduction() = false for development")
	}
}

func TestEnvVarExpansion(t *testing.T) {
	os.Setenv("TEST_DB_PASSWORD", "supersecret")
	defer os.Unsetenv("TEST_DB_PASSWORD")

	content := "database:\n  password: \"$TEST_DB_PASSWORD\"\n"

	f, err := os.CreateTemp("", "safebase-env-*.yml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	f.WriteString(content)
	f.Close()

	cfg, err := Load(f.Name())
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Database.Password != "supersecret" {
		t.Errorf("env var not expanded: got %s", cfg.Database.Password)
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load("/nonexistent/path/safebase.yml")
	if err == nil {
		t.Error("expected error for missing config file")
	}
}
