package proxy

import (
	"context"
	"fmt"

	"go.uber.org/zap"

	"github.com/ThiruvarankanM/SafeBase/internal/approval"
	"github.com/ThiruvarankanM/SafeBase/internal/audit"
	"github.com/ThiruvarankanM/SafeBase/internal/auth"
	"github.com/ThiruvarankanM/SafeBase/internal/config"
	"github.com/ThiruvarankanM/SafeBase/internal/metrics"
	"github.com/ThiruvarankanM/SafeBase/internal/parser"
	"github.com/ThiruvarankanM/SafeBase/internal/shadow"
)

type Decision int

const (
	DecisionAllow Decision = iota
	DecisionBlock
	DecisionPending // waiting for approval
)

type QueryContext struct {
	SQL        string
	User       *auth.User
	ClientAddr string
	Database   string
}

// Queuer is the approval queue interface, allowing test mocks.
type Queuer interface {
	Submit(ctx context.Context, c *parser.Classification, userID, username, role, clientAddr, database, environment string) (*approval.Request, error)
	Wait(ctx context.Context, requestID string) (approval.Status, error)
}

// Notifier is the notification interface, allowing test mocks.
type Notifier interface {
	NotifyPending(req *approval.Request) error
	NotifyBlocked(req *approval.Request) error
}

type Handler struct {
	cfg        *config.Config
	classifier *parser.Classifier
	queue      Queuer
	notifier   Notifier
	auditor    *audit.Logger
	shadow     *shadow.Executor
	log        *zap.Logger
}

func NewHandler(
	cfg *config.Config,
	classifier *parser.Classifier,
	queue Queuer,
	notifier Notifier,
	auditor *audit.Logger,
	log *zap.Logger,
) *Handler {
	var shadowExec *shadow.Executor
	if cfg.Shadow.Enabled && cfg.Shadow.PostgresURL != "" {
		shadowExec = shadow.NewExecutor(cfg.Shadow.PostgresURL)
		log.Info("shadow execution enabled")
	}
	return &Handler{
		shadow:     shadowExec,
		cfg:        cfg,
		classifier: classifier,
		queue:      queue,
		notifier:   notifier,
		auditor:    auditor,
		log:        log,
	}
}

// Process runs a SQL query through the full SafeBase pipeline.
// Returns DecisionAllow if the query should proceed, DecisionBlock if denied,
// or an error if something unexpected happened.
func (h *Handler) Process(ctx context.Context, qctx *QueryContext) (Decision, error) {
	isAIAgent := qctx.User != nil && qctx.User.Role == auth.RoleAIAgent

	c := h.classifier.Classify(qctx.SQL, isAIAgent)

	userID, username, role := h.userFields(qctx.User)

	h.log.Info("query classified",
		zap.String("risk", c.Risk.String()),
		zap.String("type", c.QueryType.String()),
		zap.String("user", username),
		zap.String("db", qctx.Database),
		zap.Strings("tables", c.TableNames),
		zap.Bool("ai_agent", isAIAgent),
	)

	// AI agents: block all destructive ops immediately
	if isAIAgent && c.QueryType.IsDestructive() {
		h.auditor.LogQuery(c, audit.ActionQueryBlocked, userID, username, role, qctx.ClientAddr, qctx.Database)
		metrics.Global.IncBlocked()
		return DecisionBlock, fmt.Errorf("AI agent attempted destructive operation (%s) — blocked by SafeBase", c.QueryType.String())
	}

	// AI agents: reads allowed, writes require approval
	if isAIAgent && c.QueryType.IsWrite() {
		return h.requestApproval(ctx, c, qctx, userID, username, role)
	}

	// Production environment: escalate all writes to at least medium
	if h.cfg.IsProduction() && c.Risk == parser.RiskLow && c.QueryType.IsWrite() {
		c.Risk = parser.RiskMedium
		c.Reason = "Production environment — write operations require notification"
	}

	switch c.Risk {
	case parser.RiskLow:
		h.auditor.LogQuery(c, audit.ActionQueryAllowed, userID, username, role, qctx.ClientAddr, qctx.Database)
		metrics.Global.IncAllowed()
		return DecisionAllow, nil

	case parser.RiskMedium:
		switch h.cfg.Risk.Medium {
		case "allow":
			h.auditor.LogQuery(c, audit.ActionQueryAllowed, userID, username, role, qctx.ClientAddr, qctx.Database)
			return DecisionAllow, nil
		case "notify":
			return h.requestApproval(ctx, c, qctx, userID, username, role)
		case "block":
			h.auditor.LogQuery(c, audit.ActionQueryBlocked, userID, username, role, qctx.ClientAddr, qctx.Database)
			return DecisionBlock, fmt.Errorf("medium-risk query blocked by policy: %s", c.Reason)
		default:
			return h.requestApproval(ctx, c, qctx, userID, username, role)
		}

	case parser.RiskCritical:
		// DBA can bypass in dev, but not in prod
		if qctx.User != nil && qctx.User.Role == auth.RoleDBA && !h.cfg.IsProduction() {
			h.log.Warn("DBA running critical query in non-prod", zap.String("sql", qctx.SQL))
			h.auditor.LogQuery(c, audit.ActionQueryAllowed, userID, username, role, qctx.ClientAddr, qctx.Database)
			return DecisionAllow, nil
		}
		return h.requestApproval(ctx, c, qctx, userID, username, role)

	default:
		h.auditor.LogQuery(c, audit.ActionQueryAllowed, userID, username, role, qctx.ClientAddr, qctx.Database)
		return DecisionAllow, nil
	}
}

func (h *Handler) requestApproval(ctx context.Context, c *parser.Classification, qctx *QueryContext, userID, username, role string) (Decision, error) {
	// Shadow execution: run on shadow DB first to get row impact
	if h.shadow != nil && c.QueryType.IsWrite() {
		result, err := h.shadow.Run(ctx, c)
		if err != nil {
			h.log.Warn("shadow execution failed", zap.Error(err))
		} else if result.Error != "" {
			h.log.Warn("shadow query error", zap.String("error", result.Error))
		} else {
			c.EstimatedRows = result.RowsAffected
			c.Reason = fmt.Sprintf("%s — shadow dry-run: %s", c.Reason, result.CommandTag)
			h.log.Info("shadow execution complete",
				zap.String("tag", result.CommandTag),
				zap.Int64("rows", result.RowsAffected),
			)
		}
	}

	req, err := h.queue.Submit(ctx, c, userID, username, role, qctx.ClientAddr, qctx.Database, h.cfg.Environment)
	if err != nil {
		h.log.Error("failed to submit approval request", zap.Error(err))
		// Fail safe: block if we can't queue
		return DecisionBlock, fmt.Errorf("approval system unavailable — query blocked for safety")
	}

	h.auditor.LogQuery(c, audit.ActionQueryPending, userID, username, role, qctx.ClientAddr, qctx.Database)
	metrics.Global.IncPending()

	// Notify (non-blocking — don't fail the query if Slack is down)
	if c.Risk == parser.RiskCritical {
		go h.notifier.NotifyBlocked(req)
	} else {
		go h.notifier.NotifyPending(req)
	}

	h.log.Info("waiting for approval",
		zap.String("request_id", req.ID),
		zap.String("sql", qctx.SQL),
	)

	status, err := h.queue.Wait(ctx, req.ID)
	if err != nil {
		return DecisionBlock, fmt.Errorf("approval wait error: %w", err)
	}

	switch status {
	case approval.StatusApproved:
		h.auditor.Log(&audit.Entry{
			Action:   audit.ActionQueryApproved,
			UserID:   userID,
			Username: username,
			SQL:      c.SQL,
			Risk:     c.Risk.String(),
		})
		metrics.Global.IncApproved()
		return DecisionAllow, nil

	case approval.StatusCanceled:
		h.auditor.LogQuery(c, audit.ActionQueryCanceled, userID, username, role, qctx.ClientAddr, qctx.Database)
		metrics.Global.IncCanceled()
		return DecisionBlock, fmt.Errorf("query canceled by operator")

	case approval.StatusTimeout:
		h.auditor.LogQuery(c, audit.ActionQueryTimeout, userID, username, role, qctx.ClientAddr, qctx.Database)
		metrics.Global.IncTimeout()
		return DecisionBlock, fmt.Errorf("approval timeout — query blocked after %d seconds", h.cfg.Approval.TimeoutSeconds)

	default:
		return DecisionBlock, fmt.Errorf("unexpected approval status: %s", status)
	}
}

func (h *Handler) userFields(u *auth.User) (id, username, role string) {
	if u == nil {
		return "anonymous", "anonymous", "unknown"
	}
	return u.ID, u.Username, string(u.Role)
}
