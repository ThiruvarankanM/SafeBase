package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Proxy         ProxyConfig                    `yaml:"proxy"`
	Database      DatabaseConfig                 `yaml:"database"`
	Risk          RiskConfig                     `yaml:"risk"`
	Approval      ApprovalConfig                 `yaml:"approval"`
	Environment   string                         `yaml:"environment"`
	Environments  map[string]EnvironmentConfig   `yaml:"environments"`
	AIAgents      AIAgentConfig                  `yaml:"ai_agents"`
	Notifications NotificationConfig             `yaml:"notifications"`
	Audit         AuditConfig                    `yaml:"audit"`
	Shadow        ShadowConfig                   `yaml:"shadow"`
	Recovery      RecoveryConfig                 `yaml:"recovery"`
	Auth          AuthConfig                     `yaml:"auth"`
}

type ProxyConfig struct {
	Host         string `yaml:"host"`
	PostgresPort int    `yaml:"postgres_port"`
	MySQLPort    int    `yaml:"mysql_port"`
	MetricsPort  int    `yaml:"metrics_port"`
	TLS          bool   `yaml:"tls"`
	TLSCert      string `yaml:"tls_cert"`
	TLSKey       string `yaml:"tls_key"`
}

type DatabaseConfig struct {
	Host         string `yaml:"host"`
	PostgresPort int    `yaml:"postgres_port"`
	MySQLPort    int    `yaml:"mysql_port"`
	Name         string `yaml:"name"`
	User         string `yaml:"user"`
	Password     string `yaml:"password"`
}

type RiskConfig struct {
	Low      string `yaml:"low"`
	Medium   string `yaml:"medium"`
	Critical string `yaml:"critical"`
}

type ApprovalConfig struct {
	TimeoutSeconds int `yaml:"timeout_seconds"`
}

type EnvironmentConfig struct {
	ExtraConfirmation bool   `yaml:"extra_confirmation"`
	RiskOverride      string `yaml:"risk_override"`
}

type AIAgentConfig struct {
	DefaultRole      string `yaml:"default_role"`
	AllowReads       bool   `yaml:"allow_reads"`
	BlockDestructive bool   `yaml:"block_destructive"`
}

type NotificationConfig struct {
	Slack SlackConfig `yaml:"slack"`
	Email EmailConfig `yaml:"email"`
}

type SlackConfig struct {
	Enabled    bool   `yaml:"enabled"`
	WebhookURL string `yaml:"webhook_url"`
	Channel    string `yaml:"channel"`
}

type EmailConfig struct {
	Enabled bool     `yaml:"enabled"`
	From    string   `yaml:"from"`
	To      []string `yaml:"to"`
}

type AuditConfig struct {
	Enabled    bool   `yaml:"enabled"`
	Path       string `yaml:"path"`
	MaxSizeMB  int    `yaml:"max_size_mb"`
	MaxBackups int    `yaml:"max_backups"`
}

type ShadowConfig struct {
	Enabled     bool   `yaml:"enabled"`
	PostgresURL string `yaml:"postgres_url"`
}

type RecoveryConfig struct {
	Enabled     bool   `yaml:"enabled"`
	StoragePath string `yaml:"storage_path"`
}

type AuthConfig struct {
	JWTSecret         string `yaml:"jwt_secret"`
	TokenExpiryHours  int    `yaml:"token_expiry_hours"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	// Expand environment variables
	expanded := os.ExpandEnv(string(data))

	var cfg Config
	if err := yaml.Unmarshal([]byte(expanded), &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	setDefaults(&cfg)
	return &cfg, nil
}

func setDefaults(cfg *Config) {
	if cfg.Proxy.Host == "" {
		cfg.Proxy.Host = "0.0.0.0"
	}
	if cfg.Proxy.PostgresPort == 0 {
		cfg.Proxy.PostgresPort = 5433
	}
	if cfg.Proxy.MySQLPort == 0 {
		cfg.Proxy.MySQLPort = 3307
	}
	if cfg.Proxy.MetricsPort == 0 {
		cfg.Proxy.MetricsPort = 9090
	}
	if cfg.Approval.TimeoutSeconds == 0 {
		cfg.Approval.TimeoutSeconds = 60
	}
	if cfg.Environment == "" {
		cfg.Environment = "development"
	}
	if cfg.Audit.Path == "" {
		cfg.Audit.Path = "./audit.log"
	}
	if cfg.Audit.MaxSizeMB == 0 {
		cfg.Audit.MaxSizeMB = 100
	}
	if cfg.Audit.MaxBackups == 0 {
		cfg.Audit.MaxBackups = 10
	}
	if cfg.Auth.JWTSecret == "" {
		cfg.Auth.JWTSecret = "change-this-in-production"
	}
	if cfg.Auth.TokenExpiryHours == 0 {
		cfg.Auth.TokenExpiryHours = 24
	}
}

func (c *Config) IsProduction() bool {
	return c.Environment == "production"
}

func (c *Config) EnvConfig() EnvironmentConfig {
	if ec, ok := c.Environments[c.Environment]; ok {
		return ec
	}
	return EnvironmentConfig{}
}
