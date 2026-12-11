package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"go.uber.org/zap"

	"github.com/redis/go-redis/v9"
	"github.com/ThiruvarankanM/SafeBase/internal/approval"
	"github.com/ThiruvarankanM/SafeBase/internal/audit"
	"github.com/ThiruvarankanM/SafeBase/internal/config"
	"github.com/ThiruvarankanM/SafeBase/internal/metrics"
	"github.com/ThiruvarankanM/SafeBase/internal/parser"
	"github.com/ThiruvarankanM/SafeBase/internal/proxy"
)

func main() {
	configPath := flag.String("config", "safebase.yml", "path to safebase.yml")
	flag.Parse()

	// Logger
	log, err := zap.NewProduction()
	if err != nil {
		fmt.Fprintf(os.Stderr, "init logger: %v\n", err)
		os.Exit(1)
	}
	defer log.Sync()

	// Config
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatal("load config", zap.String("path", *configPath), zap.Error(err))
	}

	log.Info("SafeBase starting",
		zap.String("environment", cfg.Environment),
		zap.String("postgres_proxy", fmt.Sprintf(":%d", cfg.Proxy.PostgresPort)),
		zap.String("mysql_proxy", fmt.Sprintf(":%d", cfg.Proxy.MySQLPort)),
		zap.String("metrics", fmt.Sprintf(":%d", cfg.Proxy.MetricsPort)),
	)

	metrics.StartServer(fmt.Sprintf(":%d", cfg.Proxy.MetricsPort), log)

	// Audit logger
	auditor, err := audit.NewLogger(cfg.Audit.Path, cfg.Environment, cfg.Audit.Enabled)
	if err != nil {
		log.Fatal("init audit logger", zap.Error(err))
	}
	defer auditor.Close()

	// Redis
	rdb := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
	})
	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		log.Warn("redis unavailable — approval queue disabled", zap.Error(err))
	}

	// Approval queue + notifier
	queue := approval.NewQueue(rdb, cfg.Approval.TimeoutSeconds)
	notifier := approval.NewNotifier(
		cfg.Notifications.Slack.WebhookURL,
		cfg.Notifications.Slack.Enabled,
		"http://localhost:3000",
	)

	// SQL classifier
	classifier := parser.NewClassifier()

	// Query handler (the safety pipeline)
	handler := proxy.NewHandler(cfg, classifier, queue, notifier, auditor, log)

	// Proxy server
	server := proxy.NewServer(cfg, handler, log)

	// Graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Info("shutting down", zap.String("signal", sig.String()))
		cancel()
	}()

	if err := server.Start(ctx); err != nil {
		log.Fatal("server error", zap.Error(err))
	}
}
