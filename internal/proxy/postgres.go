package proxy

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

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
	pgGSSENCRequest    = 80877104
)

type pgSession struct {
	clientConn net.Conn
	serverConn net.Conn
	user       *auth.User
	database   string
	handler    *Handler
	cfg        *config.Config
	log        *zap.Logger

	mu       sync.Mutex // guards writes to clientConn
	txStatus atomic.Uint32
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

	// Decline SSL and GSS encryption requests until the real startup message arrives
	for isEncryptionRequest(startupData) {
		clientConn.Write([]byte{'N'})
		startupData, err = readStartupMessage(clientConn)
		if err != nil {
			log.Error("read startup after encryption decline", zap.Error(err))
			return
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

		switch msgType {
		case pgMsgReadyForQuery:
			return nil
		case 'E':
			return fmt.Errorf("server rejected login: %s", pgErrorMessage(body))
		case 'R':
			if len(body) >= 4 && authNeedsReply(binary.BigEndian.Uint32(body[:4])) {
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

// authNeedsReply reports whether the client answers this auth request.
// AuthOK (0) and SASLFinal (12) carry no reply, so waiting would hang.
func authNeedsReply(authType uint32) bool {
	switch authType {
	case 3, 5, 7, 8, 9, 10, 11: // cleartext, MD5, GSS, GSSContinue, SSPI, SASL, SASLContinue
		return true
	}
	return false
}

func isEncryptionRequest(startup []byte) bool {
	if len(startup) != 8 {
		return false
	}
	code := binary.BigEndian.Uint32(startup[4:8])
	return code == pgSSLRequest || code == pgGSSENCRequest
}

func pgErrorMessage(body []byte) string {
	for i := 0; i < len(body) && body[i] != 0; {
		end := indexNull(body, i+1)
		if end < 0 {
			break
		}
		if body[i] == 'M' {
			return string(body[i+1 : end])
		}
		i = end + 1
	}
	return "unknown error"
}

func (s *pgSession) runQueryLoop() {
	s.txStatus.Store('I')
	go s.relayServerToClient()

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
			if msg, blocked := s.check(extractCString(body)); blocked {
				// The server is idle, so we answer for it
				s.writeClient('E', pgErrorBody(msg))
				s.writeClient(pgMsgReadyForQuery, []byte{byte(s.txStatus.Load())})
				continue
			}

		case pgMsgParse:
			if msg, blocked := s.check(s.extractParseSQL(body)); blocked {
				// Skip the rest of this batch, then let the server close it with ReadyForQuery
				s.writeClient('E', pgErrorBody(msg))
				if !s.skipUntilSync() {
					return
				}
				msgType, body = pgMsgSync, nil
			}
		}

		if err := writePGMessage(s.serverConn, msgType, body); err != nil {
			s.log.Error("forward message to server", zap.Error(err))
			return
		}
	}
}

// relayServerToClient copies every server message to the client as it arrives.
func (s *pgSession) relayServerToClient() {
	defer s.clientConn.Close()
	for {
		msgType, body, err := readPGMessage(s.serverConn)
		if err != nil {
			return
		}
		if msgType == pgMsgReadyForQuery && len(body) == 1 {
			s.txStatus.Store(uint32(body[0]))
		}
		if err := s.writeClient(msgType, body); err != nil {
			return
		}
	}
}

func (s *pgSession) writeClient(msgType byte, body []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return writePGMessage(s.clientConn, msgType, body)
}

func (s *pgSession) skipUntilSync() bool {
	for {
		msgType, _, err := readPGMessage(s.clientConn)
		if err != nil || msgType == pgMsgTerminate {
			return false
		}
		if msgType == pgMsgSync {
			return true
		}
	}
}

// check runs sql through the safety pipeline and returns the reason when it is blocked.
func (s *pgSession) check(sql string) (string, bool) {
	if strings.TrimSpace(sql) == "" {
		return "", false
	}
	ctx, cancel := contextWithTimeout(s.cfg.Approval.TimeoutSeconds)
	defer cancel()

	decision, err := s.handler.Process(ctx, &QueryContext{
		SQL:        sql,
		User:       s.user,
		ClientAddr: s.clientConn.RemoteAddr().String(),
		Database:   s.database,
	})
	if err != nil {
		return err.Error(), true
	}
	if decision == DecisionBlock {
		return "query blocked by SafeBase", true
	}
	return "", false
}

func pgErrorBody(message string) []byte {
	var b []byte
	b = append(b, 'S')
	b = append(b, "ERROR"...)
	b = append(b, 0, 'C')
	b = append(b, "42501"...) // insufficient_privilege
	b = append(b, 0, 'M')
	b = append(b, "SafeBase: "+message...)
	return append(b, 0, 0)
}

func (s *pgSession) extractParseSQL(body []byte) string {
	// Parse message: statement name (cstring), then query (cstring)
	nameEnd := indexNull(body, 0)
	if nameEnd < 0 || nameEnd+1 >= len(body) {
		return ""
	}
	sqlEnd := indexNull(body, nameEnd+1)
	if sqlEnd < 0 {
		return ""
	}
	return string(body[nameEnd+1 : sqlEnd])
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
