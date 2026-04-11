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
	"github.com/safebase/safebase/internal/approval"
	"github.com/safebase/safebase/internal/audit"
	"github.com/safebase/safebase/internal/config"
	"github.com/safebase/safebase/internal/parser"
	"github.com/safebase/safebase/internal/proxy"
	safemcp "github.com/safebase/safebase/mcp"
)

func main() {
	configPath := flag.String("config", "safebase.yml", "path to safebase.yml")
	flag.Parse()

	// MCP uses stderr for logs (stdout is the MCP protocol wire)
	log, _ := zap.NewProduction(zap.WithCaller(false))
	log = log.WithOptions(zap.WrapCore(func(c zap.Core) zap.Core { return c }))
	defer log.Sync()

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}

	auditor, err := audit.NewLogger(cfg.Audit.Path, cfg.Environment, cfg.Audit.Enabled)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init audit: %v\n", err)
		os.Exit(1)
	}
	defer auditor.Close()

	rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})
	queue := approval.NewQueue(rdb, cfg.Approval.TimeoutSeconds)
	notifier := approval.NewNotifier(
		cfg.Notifications.Slack.WebhookURL,
		cfg.Notifications.Slack.Enabled,
		"http://localhost:3000",
	)

	classifier := parser.NewClassifier()
	handler := proxy.NewHandler(cfg, classifier, queue, notifier, auditor, log)

	mcpServer := safemcp.NewServer(cfg, classifier, queue, notifier, auditor, handler, log)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	if err := mcpServer.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "mcp server error: %v\n", err)
		os.Exit(1)
	}
}
