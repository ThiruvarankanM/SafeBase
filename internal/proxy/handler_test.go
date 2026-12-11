package proxy

import (
	"context"
	"os"
	"testing"

	"go.uber.org/zap"

	"github.com/ThiruvarankanM/SafeBase/internal/approval"
	"github.com/ThiruvarankanM/SafeBase/internal/audit"
	"github.com/ThiruvarankanM/SafeBase/internal/auth"
	"github.com/ThiruvarankanM/SafeBase/internal/config"
	"github.com/ThiruvarankanM/SafeBase/internal/parser"
)

// mockQueue returns a fixed status for every Wait call.
type mockQueue struct {
	status approval.Status
}

func (q *mockQueue) Submit(_ context.Context, c *parser.Classification, _, _, _, _, _, _ string) (*approval.Request, error) {
	return &approval.Request{ID: "test-id", SQL: c.SQL, Risk: c.Risk.String()}, nil
}
func (q *mockQueue) Wait(_ context.Context, _ string) (approval.Status, error) {
	return q.status, nil
}

// mockNotifier drops all notifications silently.
type mockNotifier struct{}

func (n *mockNotifier) NotifyPending(_ *approval.Request) error { return nil }
func (n *mockNotifier) NotifyBlocked(_ *approval.Request) error { return nil }

func newTestHandler(t *testing.T, env string, queueStatus approval.Status) *Handler {
	t.Helper()
	cfg := &config.Config{
		Environment: env,
		Risk:        config.RiskConfig{Low: "allow", Medium: "notify", Critical: "block"},
		Approval:    config.ApprovalConfig{TimeoutSeconds: 5},
	}
	log, _ := zap.NewDevelopment()
	auditor, _ := audit.NewLogger(os.DevNull, env, false)
	return &Handler{
		cfg:        cfg,
		classifier: parser.NewClassifier(),
		queue:      &mockQueue{status: queueStatus},
		notifier:   &mockNotifier{},
		auditor:    auditor,
		log:        log,
	}
}

func devUser() *auth.User {
	return &auth.User{ID: "1", Username: "dev", Role: auth.RoleDeveloper}
}
func aiUser() *auth.User {
	return &auth.User{ID: "agent-1", Username: "cursor", Role: auth.RoleAIAgent, IsAgent: true}
}

func TestHandler_SelectAlwaysAllowed(t *testing.T) {
	h := newTestHandler(t, "development", approval.StatusApproved)
	decision, err := h.Process(context.Background(), &QueryContext{
		SQL: "SELECT * FROM users", User: devUser(), Database: "mydb",
	})
	if err != nil || decision != DecisionAllow {
		t.Errorf("SELECT should always be allowed, got decision=%v err=%v", decision, err)
	}
}

func TestHandler_InsertAllowed(t *testing.T) {
	h := newTestHandler(t, "development", approval.StatusApproved)
	decision, err := h.Process(context.Background(), &QueryContext{
		SQL: "INSERT INTO logs (msg) VALUES ('test')", User: devUser(), Database: "mydb",
	})
	if err != nil || decision != DecisionAllow {
		t.Errorf("INSERT should be allowed in dev, got decision=%v err=%v", decision, err)
	}
}

func TestHandler_DeleteWithWhere_RequiresApproval_ThenAllowed(t *testing.T) {
	h := newTestHandler(t, "development", approval.StatusApproved)
	decision, err := h.Process(context.Background(), &QueryContext{
		SQL: "DELETE FROM orders WHERE status = 'old'", User: devUser(), Database: "mydb",
	})
	if err != nil || decision != DecisionAllow {
		t.Errorf("approved DELETE should be allowed, got decision=%v err=%v", decision, err)
	}
}

func TestHandler_DeleteWithWhere_Canceled(t *testing.T) {
	h := newTestHandler(t, "development", approval.StatusCanceled)
	decision, _ := h.Process(context.Background(), &QueryContext{
		SQL: "DELETE FROM orders WHERE status = 'old'", User: devUser(), Database: "mydb",
	})
	if decision != DecisionBlock {
		t.Errorf("canceled DELETE should be blocked, got %v", decision)
	}
}

func TestHandler_DropTable_ApprovalTimeout(t *testing.T) {
	h := newTestHandler(t, "development", approval.StatusTimeout)
	decision, _ := h.Process(context.Background(), &QueryContext{
		SQL: "DROP TABLE sessions", User: devUser(), Database: "mydb",
	})
	if decision != DecisionBlock {
		t.Errorf("timeout should block query, got %v", decision)
	}
}

func TestHandler_AIAgent_DestructiveAlwaysBlocked(t *testing.T) {
	h := newTestHandler(t, "development", approval.StatusApproved)
	cases := []string{
		"DROP TABLE users",
		"TRUNCATE orders",
		"DELETE FROM logs",
		"ALTER TABLE users DROP COLUMN secret",
	}
	for _, sql := range cases {
		decision, err := h.Process(context.Background(), &QueryContext{
			SQL: sql, User: aiUser(), Database: "mydb",
		})
		if decision != DecisionBlock || err == nil {
			t.Errorf("AI agent destructive %q should be blocked with error, got decision=%v err=%v", sql, decision, err)
		}
	}
}

func TestHandler_AIAgent_WriteRequiresApproval(t *testing.T) {
	// Approved — should pass
	h := newTestHandler(t, "development", approval.StatusApproved)
	decision, err := h.Process(context.Background(), &QueryContext{
		SQL: "UPDATE users SET name = 'x' WHERE id = 1", User: aiUser(), Database: "mydb",
	})
	if err != nil || decision != DecisionAllow {
		t.Errorf("AI agent write with approval should pass, got decision=%v err=%v", decision, err)
	}

	// Canceled — should block
	h2 := newTestHandler(t, "development", approval.StatusCanceled)
	decision2, _ := h2.Process(context.Background(), &QueryContext{
		SQL: "INSERT INTO events (name) VALUES ('x')", User: aiUser(), Database: "mydb",
	})
	if decision2 != DecisionBlock {
		t.Errorf("AI agent write canceled should block, got %v", decision2)
	}
}

func TestHandler_ProductionEscalatesWrites(t *testing.T) {
	// In production, even a low-risk INSERT should get escalated to notify
	h := newTestHandler(t, "production", approval.StatusApproved)
	decision, err := h.Process(context.Background(), &QueryContext{
		SQL: "INSERT INTO logs (msg) VALUES ('test')", User: devUser(), Database: "mydb",
	})
	// Even escalated, if approved it should pass
	if err != nil || decision != DecisionAllow {
		t.Errorf("approved production write should pass, got decision=%v err=%v", decision, err)
	}
}
