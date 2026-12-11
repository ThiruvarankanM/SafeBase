package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/ThiruvarankanM/SafeBase/internal/parser"
)

type Action string

const (
	ActionQueryAllowed  Action = "QUERY_ALLOWED"
	ActionQueryBlocked  Action = "QUERY_BLOCKED"
	ActionQueryPending  Action = "QUERY_PENDING"
	ActionQueryApproved Action = "QUERY_APPROVED"
	ActionQueryCanceled Action = "QUERY_CANCELED"
	ActionQueryTimeout  Action = "QUERY_TIMEOUT"
	ActionConnect       Action = "CONNECT"
	ActionDisconnect    Action = "DISCONNECT"
)

type Entry struct {
	ID          string             `json:"id"`
	Timestamp   time.Time          `json:"timestamp"`
	Action      Action             `json:"action"`
	UserID      string             `json:"user_id,omitempty"`
	Username    string             `json:"username,omitempty"`
	Role        string             `json:"role,omitempty"`
	ClientAddr  string             `json:"client_addr,omitempty"`
	Database    string             `json:"database,omitempty"`
	Environment string             `json:"environment"`
	SQL         string             `json:"sql,omitempty"`
	Risk        string             `json:"risk,omitempty"`
	QueryType   string             `json:"query_type,omitempty"`
	Tables      []string           `json:"tables,omitempty"`
	Reason      string             `json:"reason,omitempty"`
	IsAIAgent   bool               `json:"is_ai_agent"`
	ApprovedBy  string             `json:"approved_by,omitempty"`
	DurationMs  int64              `json:"duration_ms,omitempty"`
}

type Logger struct {
	mu          sync.Mutex
	file        *os.File
	path        string
	environment string
	enabled     bool
}

func NewLogger(path string, environment string, enabled bool) (*Logger, error) {
	if !enabled {
		return &Logger{enabled: false}, nil
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}

	return &Logger{
		file:        f,
		path:        path,
		environment: environment,
		enabled:     true,
	}, nil
}

func (l *Logger) Log(entry *Entry) error {
	if !l.enabled {
		return nil
	}

	entry.ID = uuid.New().String()
	entry.Timestamp = time.Now().UTC()
	entry.Environment = l.environment

	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	_, err = l.file.Write(append(data, '\n'))
	return err
}

func (l *Logger) LogQuery(c *parser.Classification, action Action, userID, username, role, clientAddr, database string) error {
	return l.Log(&Entry{
		Action:     action,
		UserID:     userID,
		Username:   username,
		Role:       role,
		ClientAddr: clientAddr,
		Database:   database,
		SQL:        c.SQL,
		Risk:       c.Risk.String(),
		QueryType:  c.QueryType.String(),
		Tables:     c.TableNames,
		Reason:     c.Reason,
		IsAIAgent:  c.IsAIAgent,
	})
}

func (l *Logger) LogConnect(userID, username, role, clientAddr, database string) error {
	return l.Log(&Entry{
		Action:     ActionConnect,
		UserID:     userID,
		Username:   username,
		Role:       role,
		ClientAddr: clientAddr,
		Database:   database,
	})
}

func (l *Logger) LogDisconnect(userID, clientAddr string) error {
	return l.Log(&Entry{
		Action:     ActionDisconnect,
		UserID:     userID,
		ClientAddr: clientAddr,
	})
}

func (l *Logger) Close() error {
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}
