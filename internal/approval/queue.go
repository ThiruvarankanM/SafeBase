package approval

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/ThiruvarankanM/SafeBase/internal/parser"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

type Status string

const (
	StatusPending  Status = "pending"
	StatusApproved Status = "approved"
	StatusCanceled Status = "canceled"
	StatusTimeout  Status = "timeout"
)

type Request struct {
	ID          string     `json:"id"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	Status      Status     `json:"status"`
	SQL         string     `json:"sql"`
	Risk        string     `json:"risk"`
	QueryType   string     `json:"query_type"`
	Tables      []string   `json:"tables"`
	Reason      string     `json:"reason"`
	UserID      string     `json:"user_id"`
	Username    string     `json:"username"`
	Role        string     `json:"role"`
	ClientAddr  string     `json:"client_addr"`
	Database    string     `json:"database"`
	Environment string     `json:"environment"`
	IsAIAgent   bool       `json:"is_ai_agent"`
	ApprovedBy  string     `json:"approved_by,omitempty"`
	ApprovedAt  *time.Time `json:"approved_at,omitempty"`
}

const (
	keyPrefix    = "safebase:approval:"
	pendingSet   = "safebase:approvals:pending"
	resultSuffix = ":result"
)

type Queue struct {
	rdb     *redis.Client
	timeout time.Duration
}

func NewQueue(rdb *redis.Client, timeoutSeconds int) *Queue {
	return &Queue{
		rdb:     rdb,
		timeout: time.Duration(timeoutSeconds) * time.Second,
	}
}

func (q *Queue) Submit(ctx context.Context, c *parser.Classification, userID, username, role, clientAddr, database, environment string) (*Request, error) {
	req := &Request{
		ID:          uuid.New().String(),
		CreatedAt:   time.Now().UTC(),
		ExpiresAt:   time.Now().UTC().Add(q.timeout),
		Status:      StatusPending,
		SQL:         c.SQL,
		Risk:        c.Risk.String(),
		QueryType:   c.QueryType.String(),
		Tables:      c.TableNames,
		Reason:      c.Reason,
		UserID:      userID,
		Username:    username,
		Role:        role,
		ClientAddr:  clientAddr,
		Database:    database,
		Environment: environment,
		IsAIAgent:   c.IsAIAgent,
	}

	data, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	pipe := q.rdb.Pipeline()
	pipe.Set(ctx, keyPrefix+req.ID, data, q.timeout+10*time.Second)
	pipe.SAdd(ctx, pendingSet, req.ID)
	pipe.Expire(ctx, pendingSet, 24*time.Hour)

	if _, err := pipe.Exec(ctx); err != nil {
		return nil, fmt.Errorf("submit to redis: %w", err)
	}

	return req, nil
}

// Wait blocks until the request is approved, canceled, or times out.
func (q *Queue) Wait(ctx context.Context, requestID string) (Status, error) {
	resultKey := keyPrefix + requestID + resultSuffix
	deadline := time.Now().Add(q.timeout)

	for {
		if time.Now().After(deadline) {
			q.setStatus(ctx, requestID, StatusTimeout, "")
			return StatusTimeout, nil
		}

		// Poll for result with short sleep
		val, err := q.rdb.Get(ctx, resultKey).Result()
		if err == nil {
			return Status(val), nil
		}
		if err != redis.Nil {
			return StatusTimeout, fmt.Errorf("redis get: %w", err)
		}

		select {
		case <-ctx.Done():
			return StatusTimeout, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (q *Queue) Approve(ctx context.Context, requestID, approverID string) error {
	return q.setStatus(ctx, requestID, StatusApproved, approverID)
}

func (q *Queue) Cancel(ctx context.Context, requestID string) error {
	return q.setStatus(ctx, requestID, StatusCanceled, "")
}

func (q *Queue) setStatus(ctx context.Context, requestID string, status Status, approverID string) error {
	resultKey := keyPrefix + requestID + resultSuffix

	// Update the request record
	req, err := q.Get(ctx, requestID)
	if err == nil && req != nil {
		req.Status = status
		if approverID != "" {
			req.ApprovedBy = approverID
			now := time.Now().UTC()
			req.ApprovedAt = &now
		}
		if data, err := json.Marshal(req); err == nil {
			q.rdb.Set(ctx, keyPrefix+requestID, data, 10*time.Minute)
		}
	}

	pipe := q.rdb.Pipeline()
	pipe.Set(ctx, resultKey, string(status), 5*time.Minute)
	pipe.SRem(ctx, pendingSet, requestID)
	_, err = pipe.Exec(ctx)
	return err
}

func (q *Queue) Get(ctx context.Context, requestID string) (*Request, error) {
	data, err := q.rdb.Get(ctx, keyPrefix+requestID).Bytes()
	if err != nil {
		return nil, fmt.Errorf("get request: %w", err)
	}

	var req Request
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, fmt.Errorf("unmarshal request: %w", err)
	}
	return &req, nil
}

func (q *Queue) ListPending(ctx context.Context) ([]*Request, error) {
	ids, err := q.rdb.SMembers(ctx, pendingSet).Result()
	if err != nil {
		return nil, fmt.Errorf("list pending: %w", err)
	}

	var requests []*Request
	for _, id := range ids {
		req, err := q.Get(ctx, id)
		if err != nil {
			continue
		}
		if req.Status == StatusPending && time.Now().Before(req.ExpiresAt) {
			requests = append(requests, req)
		}
	}
	return requests, nil
}

// RedisFromEnv connects to REDIS_URL, or localhost when it is unset.
func RedisFromEnv() (*redis.Client, error) {
	url := os.Getenv("REDIS_URL")
	if url == "" {
		url = "redis://localhost:6379"
	}
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("parse REDIS_URL: %w", err)
	}
	return redis.NewClient(opt), nil
}
