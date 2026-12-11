// SafeBase MCP Server
// Exposes SafeBase protection as an MCP server so AI tools (Claude, Cursor, etc.)
// route all database queries through SafeBase automatically.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"go.uber.org/zap"

	"github.com/ThiruvarankanM/SafeBase/internal/approval"
	"github.com/ThiruvarankanM/SafeBase/internal/audit"
	"github.com/ThiruvarankanM/SafeBase/internal/auth"
	"github.com/ThiruvarankanM/SafeBase/internal/config"
	"github.com/ThiruvarankanM/SafeBase/internal/parser"
	"github.com/ThiruvarankanM/SafeBase/internal/proxy"
)

// JSON-RPC types
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type Response struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      interface{} `json:"id"`
	Result  interface{} `json:"result,omitempty"`
	Error   *RPCError   `json:"error,omitempty"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type Notification struct {
	JSONRPC string      `json:"jsonrpc"`
	Method  string      `json:"method"`
	Params  interface{} `json:"params,omitempty"`
}

// MCP protocol types
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Tool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema interface{} `json:"inputSchema"`
}

type ToolResult struct {
	Content []ContentBlock `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type Server struct {
	cfg        *config.Config
	classifier *parser.Classifier
	queue      *approval.Queue
	notifier   *approval.Notifier
	auditor    *audit.Logger
	handler    *proxy.Handler
	log        *zap.Logger
	reader     *bufio.Reader
	writer     io.Writer
}

func NewServer(
	cfg *config.Config,
	classifier *parser.Classifier,
	queue *approval.Queue,
	notifier *approval.Notifier,
	auditor *audit.Logger,
	handler *proxy.Handler,
	log *zap.Logger,
) *Server {
	return &Server{
		cfg:        cfg,
		classifier: classifier,
		queue:      queue,
		notifier:   notifier,
		auditor:    auditor,
		handler:    handler,
		log:        log,
		reader:     bufio.NewReader(os.Stdin),
		writer:     os.Stdout,
	}
}

func (s *Server) Run(ctx context.Context) error {
	s.log.Info("SafeBase MCP server started (stdio)")

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		line, err := s.reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("read stdin: %w", err)
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var req Request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			s.sendError(nil, -32700, "parse error")
			continue
		}

		s.handleRequest(ctx, &req)
	}
}

func (s *Server) handleRequest(ctx context.Context, req *Request) {
	switch req.Method {
	case "initialize":
		s.sendResult(req.ID, map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"capabilities": map[string]interface{}{
				"tools": map[string]interface{}{},
			},
			"serverInfo": ServerInfo{
				Name:    "safebase",
				Version: "1.0.0",
			},
		})

	case "tools/list":
		s.sendResult(req.ID, map[string]interface{}{
			"tools": s.toolList(),
		})

	case "tools/call":
		s.handleToolCall(ctx, req)

	case "notifications/initialized":
		// No response needed for notifications

	default:
		s.sendError(req.ID, -32601, fmt.Sprintf("method not found: %s", req.Method))
	}
}

func (s *Server) handleToolCall(ctx context.Context, req *Request) {
	var params struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		s.sendError(req.ID, -32602, "invalid params")
		return
	}

	switch params.Name {
	case "safebase_query":
		s.toolQuery(ctx, req.ID, params.Arguments)
	case "safebase_pending":
		s.toolPending(ctx, req.ID)
	case "safebase_approve":
		s.toolApprove(ctx, req.ID, params.Arguments)
	case "safebase_cancel":
		s.toolCancel(ctx, req.ID, params.Arguments)
	case "safebase_classify":
		s.toolClassify(req.ID, params.Arguments)
	default:
		s.sendError(req.ID, -32601, fmt.Sprintf("unknown tool: %s", params.Name))
	}
}

func (s *Server) toolQuery(ctx context.Context, id interface{}, args map[string]interface{}) {
	sql, _ := args["sql"].(string)
	database, _ := args["database"].(string)
	if sql == "" {
		s.sendToolError(id, "sql is required")
		return
	}

	// AI agents always get the ai_agent role
	user := &auth.User{
		ID:       "mcp-agent",
		Username: "AI Agent (MCP)",
		Role:     auth.RoleAIAgent,
		IsAgent:  true,
	}

	qctx := &proxy.QueryContext{
		SQL:        sql,
		User:       user,
		ClientAddr: "mcp",
		Database:   database,
	}

	approvalCtx, cancel := context.WithTimeout(ctx, 120*1000*1000*1000) // 2 min
	defer cancel()

	decision, err := s.handler.Process(approvalCtx, qctx)
	if err != nil || decision == proxy.DecisionBlock {
		msg := "Query blocked by SafeBase"
		if err != nil {
			msg = fmt.Sprintf("Query blocked: %s", err.Error())
		}
		s.sendToolResult(id, msg, true)
		return
	}

	s.sendToolResult(id, fmt.Sprintf("Query approved by SafeBase. Safe to execute:\n%s", sql), false)
}

func (s *Server) toolClassify(id interface{}, args map[string]interface{}) {
	sql, _ := args["sql"].(string)
	if sql == "" {
		s.sendToolError(id, "sql is required")
		return
	}

	c := s.classifier.Classify(sql, true)
	result := fmt.Sprintf(
		"Risk: %s\nType: %s\nTables: %v\nReason: %s\nHas WHERE: %v",
		c.Risk.String(),
		c.QueryType.String(),
		c.TableNames,
		c.Reason,
		c.HasWhere,
	)
	s.sendToolResult(id, result, false)
}

func (s *Server) toolPending(ctx context.Context, id interface{}) {
	requests, err := s.queue.ListPending(ctx)
	if err != nil {
		s.sendToolError(id, fmt.Sprintf("failed to list pending: %s", err.Error()))
		return
	}

	if len(requests) == 0 {
		s.sendToolResult(id, "No pending approval requests.", false)
		return
	}

	var sb strings.Builder
	for _, r := range requests {
		fmt.Fprintf(&sb, "ID: %s\nSQL: %s\nRisk: %s\nBy: %s\nExpires: %s\n\n",
			r.ID, r.SQL, r.Risk, r.Username, r.ExpiresAt.Format("15:04:05"))
	}
	s.sendToolResult(id, sb.String(), false)
}

func (s *Server) toolApprove(ctx context.Context, id interface{}, args map[string]interface{}) {
	requestID, _ := args["request_id"].(string)
	if requestID == "" {
		s.sendToolError(id, "request_id is required")
		return
	}
	if err := s.queue.Approve(ctx, requestID, "mcp-dba"); err != nil {
		s.sendToolError(id, fmt.Sprintf("approve failed: %s", err.Error()))
		return
	}
	s.sendToolResult(id, fmt.Sprintf("Request %s approved.", requestID), false)
}

func (s *Server) toolCancel(ctx context.Context, id interface{}, args map[string]interface{}) {
	requestID, _ := args["request_id"].(string)
	if requestID == "" {
		s.sendToolError(id, "request_id is required")
		return
	}
	if err := s.queue.Cancel(ctx, requestID); err != nil {
		s.sendToolError(id, fmt.Sprintf("cancel failed: %s", err.Error()))
		return
	}
	s.sendToolResult(id, fmt.Sprintf("Request %s canceled.", requestID), false)
}

func (s *Server) toolList() []Tool {
	return []Tool{
		{
			Name:        "safebase_query",
			Description: "Run a SQL query through SafeBase safety checks. Destructive queries require human approval. Use this for ALL database operations.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"sql":      map[string]interface{}{"type": "string", "description": "The SQL query to execute"},
					"database": map[string]interface{}{"type": "string", "description": "Target database name"},
				},
				"required": []string{"sql"},
			},
		},
		{
			Name:        "safebase_classify",
			Description: "Classify the risk level of a SQL query without executing it.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"sql": map[string]interface{}{"type": "string", "description": "The SQL query to classify"},
				},
				"required": []string{"sql"},
			},
		},
		{
			Name:        "safebase_pending",
			Description: "List all queries currently pending human approval.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		{
			Name:        "safebase_approve",
			Description: "Approve a pending query (DBA only).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"request_id": map[string]interface{}{"type": "string", "description": "The approval request ID"},
				},
				"required": []string{"request_id"},
			},
		},
		{
			Name:        "safebase_cancel",
			Description: "Cancel a pending query.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"request_id": map[string]interface{}{"type": "string", "description": "The approval request ID"},
				},
				"required": []string{"request_id"},
			},
		},
	}
}

// Response helpers

func (s *Server) sendResult(id, result interface{}) {
	s.write(Response{JSONRPC: "2.0", ID: id, Result: result})
}

func (s *Server) sendError(id interface{}, code int, msg string) {
	s.write(Response{JSONRPC: "2.0", ID: id, Error: &RPCError{Code: code, Message: msg}})
}

func (s *Server) sendToolResult(id interface{}, text string, isError bool) {
	s.sendResult(id, ToolResult{
		Content: []ContentBlock{{Type: "text", Text: text}},
		IsError: isError,
	})
}

func (s *Server) sendToolError(id interface{}, msg string) {
	s.sendToolResult(id, msg, true)
}

func (s *Server) write(v interface{}) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	fmt.Fprintf(s.writer, "%s\n", data)
}
