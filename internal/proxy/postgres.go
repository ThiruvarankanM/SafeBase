package proxy

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"go.uber.org/zap"

	"github.com/ThiruvarankanM/SafeBase/internal/auth"
	"github.com/ThiruvarankanM/SafeBase/internal/config"
)

const (
	pgMsgQuery         = 'Q'
	pgMsgParse         = 'P'
	pgMsgTerminate     = 'X'
	pgMsgSync          = 'S'
	pgMsgReadyForQuery = 'Z'
	pgSSLRequest       = 80877103
)

type pgSession struct {
	clientConn net.Conn
	serverConn net.Conn
	user       *auth.User
	database   string
	handler    *Handler
	cfg        *config.Config
	log        *zap.Logger
}

func handlePostgres(clientConn net.Conn, cfg *config.Config, handler *Handler, log *zap.Logger) {
	defer clientConn.Close()

	clientAddr := clientConn.RemoteAddr().String()
	log.Info("new postgres connection", zap.String("client", clientAddr))

	// Read startup message
	startupData, err := readStartupMessage(clientConn)
	if err != nil {
		log.Error("read startup message", zap.Error(err))
		return
	}

	// Handle SSL request
	if len(startupData) == 8 {
		version := binary.BigEndian.Uint32(startupData[4:8])
		if version == pgSSLRequest {
			// Decline SSL — send 'N'
			clientConn.Write([]byte{'N'})
			// Read the actual startup message
			startupData, err = readStartupMessage(clientConn)
			if err != nil {
				log.Error("read startup after ssl decline", zap.Error(err))
				return
			}
		}
	}

	// Parse startup message params
	params := parseStartupParams(startupData[8:])
	database := params["database"]
	if database == "" {
		database = params["user"]
	}

	// Connect to real database
	serverAddr := net.JoinHostPort(cfg.Database.Host, strconv.Itoa(cfg.Database.PostgresPort))
	serverConn, err := net.Dial("tcp", serverAddr)
	if err != nil {
		log.Error("connect to postgres server", zap.Error(err), zap.String("addr", serverAddr))
		sendPGError(clientConn, "08001", "SafeBase: cannot connect to database server")
		return
	}
	defer serverConn.Close()

	// Forward startup message to server
	if _, err := serverConn.Write(startupData); err != nil {
		log.Error("forward startup", zap.Error(err))
		return
	}

	// Create a default user from connection params
	// In production, this maps to RBAC via a SafeBase auth header or pre-shared token
	user := &auth.User{
		ID:       params["user"],
		Username: params["user"],
		Role:     auth.RoleDeveloper, // Default; override via safebase-role param
		IsAgent:  false,
	}

	if roleStr, ok := params["safebase-role"]; ok {
		if r, err := auth.RoleFromString(roleStr); err == nil {
			user.Role = r
			user.IsAgent = r == auth.RoleAIAgent
		}
	}

	if params["safebase-agent"] == "true" {
		user.Role = auth.RoleAIAgent
		user.IsAgent = true
	}

	sess := &pgSession{
		clientConn: clientConn,
		serverConn: serverConn,
		user:       user,
		database:   database,
		handler:    handler,
		cfg:        cfg,
		log:        log,
	}

	// Complete auth handshake (proxy auth exchange)
	if err := sess.proxyAuthHandshake(); err != nil {
		log.Error("auth handshake", zap.Error(err))
		return
	}

	handler.auditor.LogConnect(user.ID, user.Username, string(user.Role), clientAddr, database)
	defer handler.auditor.LogDisconnect(user.ID, clientAddr)

	// Enter main query loop
	sess.runQueryLoop()
}

func (s *pgSession) proxyAuthHandshake() error {
	// Forward all auth messages from server to client until ReadyForQuery
	for {
		msgType, body, err := readPGMessage(s.serverConn)
		if err != nil {
			return fmt.Errorf("read server auth message: %w", err)
		}

		if err := writePGMessage(s.clientConn, msgType, body); err != nil {
			return fmt.Errorf("write auth to client: %w", err)
		}

		if msgType == pgMsgReadyForQuery {
			return nil
		}

		// If server sends auth request, forward client's response
		if msgType == 'R' {
			authType := binary.BigEndian.Uint32(body[:4])
			if authType != 0 { // Not AuthOK
				// Read client's auth response
				clientMsgType, clientBody, err := readPGMessage(s.clientConn)
				if err != nil {
					return fmt.Errorf("read client auth response: %w", err)
				}
				if err := writePGMessage(s.serverConn, clientMsgType, clientBody); err != nil {
					return fmt.Errorf("forward auth to server: %w", err)
				}
			}
		}
	}
}

func (s *pgSession) runQueryLoop() {
	for {
		msgType, body, err := readPGMessage(s.clientConn)
		if err != nil {
			if err != io.EOF {
				s.log.Debug("client disconnected", zap.Error(err))
			}
			return
		}

		switch msgType {
		case pgMsgTerminate:
			writePGMessage(s.serverConn, msgType, body)
			return

		case pgMsgQuery:
			sql := extractCString(body)
			s.handleQuery(sql, msgType, body)

		case pgMsgParse:
			// Extended query: Parse message contains SQL
			sql := s.extractParseSQL(body)
			if sql != "" {
				decision, err := s.processQuery(sql)
				if err != nil || decision == DecisionBlock {
					errMsg := "query blocked by SafeBase"
					if err != nil {
						errMsg = err.Error()
					}
					s.sendErrorAndSync(errMsg)
					// Drain remaining extended query messages until Sync
					s.drainUntilSync()
					continue
				}
			}
			// Forward Parse + rest of extended query
			writePGMessage(s.serverConn, msgType, body)
			s.forwardUntilReady()

		default:
			// Forward everything else transparently
			if err := writePGMessage(s.serverConn, msgType, body); err != nil {
				s.log.Error("forward message to server", zap.Error(err))
				return
			}
			s.forwardUntilReady()
		}
	}
}

func (s *pgSession) handleQuery(sql string, msgType byte, body []byte) {
	// Skip empty or non-DML statements
	trimmed := strings.TrimSpace(sql)
	if trimmed == "" {
		writePGMessage(s.serverConn, msgType, body)
		s.forwardUntilReady()
		return
	}

	clientAddr := s.clientConn.RemoteAddr().String()

	qctx := &QueryContext{
		SQL:        sql,
		User:       s.user,
		ClientAddr: clientAddr,
		Database:   s.database,
	}

	// Run through safety pipeline
	pipeCtx, cancel := contextWithTimeout(s.cfg.Approval.TimeoutSeconds)
	defer cancel()

	decision, err := s.handler.Process(pipeCtx, qctx)

	if decision == DecisionBlock || err != nil {
		errMsg := "query blocked by SafeBase"
		if err != nil {
			errMsg = err.Error()
		}
		s.sendErrorAndSync(errMsg)
		return
	}

	// Approved — forward to real database
	if err := writePGMessage(s.serverConn, msgType, body); err != nil {
		s.log.Error("forward query to server", zap.Error(err))
		return
	}
	s.forwardUntilReady()
}

func (s *pgSession) forwardUntilReady() {
	for {
		msgType, body, err := readPGMessage(s.serverConn)
		if err != nil {
			s.log.Error("read from server", zap.Error(err))
			return
		}

		if err := writePGMessage(s.clientConn, msgType, body); err != nil {
			s.log.Error("write to client", zap.Error(err))
			return
		}

		if msgType == pgMsgReadyForQuery {
			return
		}
	}
}

func (s *pgSession) drainUntilSync() {
	for {
		msgType, _, err := readPGMessage(s.clientConn)
		if err != nil {
			return
		}
		if msgType == pgMsgSync {
			return
		}
	}
}

func (s *pgSession) sendErrorAndSync(message string) {
	// Build PostgreSQL error response
	var errBody []byte
	errBody = append(errBody, 'S', 'E', 'R', 'R', 'O', 'R', 0)
	errBody = append(errBody, 'C')
	errBody = append(errBody, '4', '2', '5', '0', '1', 0) // insufficient_privilege
	errBody = append(errBody, 'M')
	errBody = append(errBody, []byte(message)...)
	errBody = append(errBody, 0, 0)

	writePGMessage(s.clientConn, 'E', errBody)
	// Send ReadyForQuery so client knows we're done
	writePGMessage(s.clientConn, pgMsgReadyForQuery, []byte{'I'})
}

func (s *pgSession) extractParseSQL(body []byte) string {
	// Parse message format: name (cstring) + query (cstring) + param count + param types
	if len(body) < 2 {
		return ""
	}
	// Skip the statement name (first null-terminated string)
	nameEnd := indexNull(body, 0)
	if nameEnd < 0 || nameEnd+1 >= len(body) {
		return ""
	}
	// SQL starts after the name
	sqlStart := nameEnd + 1
	sqlEnd := indexNull(body, sqlStart)
	if sqlEnd < 0 {
		return ""
	}
	return string(body[sqlStart:sqlEnd])
}

// Wrapper to use in handleQuery
func (s *pgSession) processQuery(sql string) (Decision, error) {
	import_ctx, cancel := contextWithTimeout(s.cfg.Approval.TimeoutSeconds + 5)
	defer cancel()

	qctx := &QueryContext{
		SQL:        sql,
		User:       s.user,
		ClientAddr: s.clientConn.RemoteAddr().String(),
		Database:   s.database,
	}
	return s.handler.Process(import_ctx, qctx)
}

// Wire protocol helpers

func readStartupMessage(conn net.Conn) ([]byte, error) {
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint32(lenBuf))
	if length < 4 || length > 10000 {
		return nil, fmt.Errorf("invalid startup message length: %d", length)
	}

	buf := make([]byte, length)
	copy(buf, lenBuf)
	if _, err := io.ReadFull(conn, buf[4:]); err != nil {
		return nil, err
	}
	return buf, nil
}

func readPGMessage(conn net.Conn) (byte, []byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, nil, err
	}

	msgType := header[0]
	length := int(binary.BigEndian.Uint32(header[1:5]))
	if length < 4 {
		return 0, nil, fmt.Errorf("invalid message length: %d", length)
	}

	body := make([]byte, length-4)
	if len(body) > 0 {
		if _, err := io.ReadFull(conn, body); err != nil {
			return 0, nil, err
		}
	}
	return msgType, body, nil
}

func writePGMessage(conn net.Conn, msgType byte, body []byte) error {
	buf := make([]byte, 5+len(body))
	buf[0] = msgType
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(body)+4))
	copy(buf[5:], body)
	_, err := conn.Write(buf)
	return err
}

func parseStartupParams(data []byte) map[string]string {
	params := make(map[string]string)
	i := 0
	for i < len(data) {
		keyEnd := indexNull(data, i)
		if keyEnd < 0 || keyEnd == i {
			break
		}
		key := string(data[i:keyEnd])
		i = keyEnd + 1

		valEnd := indexNull(data, i)
		if valEnd < 0 {
			break
		}
		val := string(data[i:valEnd])
		i = valEnd + 1

		params[key] = val
	}
	return params
}

func extractCString(data []byte) string {
	end := indexNull(data, 0)
	if end < 0 {
		return string(data)
	}
	return string(data[:end])
}

func indexNull(data []byte, start int) int {
	for i := start; i < len(data); i++ {
		if data[i] == 0 {
			return i
		}
	}
	return -1
}

func sendPGError(conn net.Conn, code, message string) {
	var body []byte
	body = append(body, 'S')
	body = append(body, []byte("FATAL")...)
	body = append(body, 0)
	body = append(body, 'C')
	body = append(body, []byte(code)...)
	body = append(body, 0)
	body = append(body, 'M')
	body = append(body, []byte(message)...)
	body = append(body, 0, 0)
	writePGMessage(conn, 'E', body)
}
