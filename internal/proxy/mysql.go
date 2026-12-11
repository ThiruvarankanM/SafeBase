package proxy

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"

	"go.uber.org/zap"

	"github.com/ThiruvarankanM/SafeBase/internal/auth"
	"github.com/ThiruvarankanM/SafeBase/internal/config"
)

const (
	mysqlCOMQuery       = 0x03
	mysqlCOMQuit        = 0x01
	mysqlCOMInitDB      = 0x02
	mysqlCOMStmtPrepare = 0x16
	mysqlCOMStmtExecute = 0x17
	mysqlCOMStmtClose   = 0x19
	mysqlCOMPing        = 0x0e
)

type mysqlSession struct {
	clientConn net.Conn
	serverConn net.Conn
	user       *auth.User
	database   string
	handler    *Handler
	cfg        *config.Config
	log        *zap.Logger
}

func handleMySQL(clientConn net.Conn, cfg *config.Config, handler *Handler, log *zap.Logger) {
	defer clientConn.Close()

	clientAddr := clientConn.RemoteAddr().String()
	log.Info("new mysql connection", zap.String("client", clientAddr))

	// Connect to real MySQL server first (we need its handshake)
	serverAddr := net.JoinHostPort(cfg.Database.Host, strconv.Itoa(cfg.Database.MySQLPort))
	serverConn, err := net.Dial("tcp", serverAddr)
	if err != nil {
		log.Error("connect to mysql server", zap.Error(err), zap.String("addr", serverAddr))
		sendMySQLError(clientConn, 1, "HY000", "SafeBase: cannot connect to database server")
		return
	}
	defer serverConn.Close()

	// Forward server's initial handshake packet to client
	handshake, err := readMySQLPacket(serverConn)
	if err != nil {
		log.Error("read mysql handshake", zap.Error(err))
		return
	}
	if err := writeMySQLPacketRaw(clientConn, handshake, 0); err != nil {
		log.Error("forward handshake to client", zap.Error(err))
		return
	}

	// Read client's handshake response
	clientHandshake, err := readMySQLPacket(clientConn)
	if err != nil {
		log.Error("read client handshake response", zap.Error(err))
		return
	}

	// Parse username from client handshake response
	username := parseMySQLUsername(clientHandshake)

	// Forward client handshake to server
	if err := writeMySQLPacketRaw(serverConn, clientHandshake, 1); err != nil {
		log.Error("forward client handshake to server", zap.Error(err))
		return
	}

	// Forward auth result from server to client
	authResult, err := readMySQLPacket(serverConn)
	if err != nil {
		log.Error("read auth result", zap.Error(err))
		return
	}
	if err := writeMySQLPacketRaw(clientConn, authResult, 2); err != nil {
		log.Error("forward auth result", zap.Error(err))
		return
	}

	// Check if auth was OK (first byte 0x00 = OK)
	if len(authResult) == 0 || authResult[0] != 0x00 {
		log.Warn("mysql auth failed", zap.String("client", clientAddr))
		return
	}

	user := &auth.User{
		ID:       username,
		Username: username,
		Role:     auth.RoleDeveloper,
		IsAgent:  false,
	}

	sess := &mysqlSession{
		clientConn: clientConn,
		serverConn: serverConn,
		user:       user,
		database:   cfg.Database.Name,
		handler:    handler,
		cfg:        cfg,
		log:        log,
	}

	handler.auditor.LogConnect(user.ID, user.Username, string(user.Role), clientAddr, sess.database)
	defer handler.auditor.LogDisconnect(user.ID, clientAddr)

	sess.runQueryLoop()
}

func (s *mysqlSession) runQueryLoop() {
	for {
		pkt, err := readMySQLPacket(s.clientConn)
		if err != nil {
			if err != io.EOF {
				s.log.Debug("mysql client disconnected", zap.Error(err))
			}
			return
		}

		if len(pkt) == 0 {
			continue
		}

		cmd := pkt[0]

		switch cmd {
		case mysqlCOMQuit:
			writeMySQLPacketRaw(s.serverConn, pkt, 0)
			return

		case mysqlCOMQuery:
			sql := string(pkt[1:])
			sql = strings.TrimSpace(sql)
			s.handleQuery(sql, pkt)

		case mysqlCOMInitDB:
			// USE database command
			s.database = string(pkt[1:])
			writeMySQLPacketRaw(s.serverConn, pkt, 0)
			s.forwardOneResponse()

		case mysqlCOMStmtPrepare:
			sql := string(pkt[1:])
			if sql != "" {
				ctx, cancel := contextWithTimeout(s.cfg.Approval.TimeoutSeconds + 5)
				qctx := &QueryContext{
					SQL:        sql,
					User:       s.user,
					ClientAddr: s.clientConn.RemoteAddr().String(),
					Database:   s.database,
				}
				decision, err := s.handler.Process(ctx, qctx)
				cancel()

				if decision == DecisionBlock || err != nil {
					errMsg := "query blocked by SafeBase"
					if err != nil {
						errMsg = err.Error()
					}
					sendMySQLError(s.clientConn, 1142, "42000", errMsg)
					continue
				}
			}
			writeMySQLPacketRaw(s.serverConn, pkt, 0)
			s.forwardOneResponse()

		default:
			writeMySQLPacketRaw(s.serverConn, pkt, 0)
			s.forwardOneResponse()
		}
	}
}

func (s *mysqlSession) handleQuery(sql string, pkt []byte) {
	if sql == "" {
		writeMySQLPacketRaw(s.serverConn, pkt, 0)
		s.forwardOneResponse()
		return
	}

	ctx, cancel := contextWithTimeout(s.cfg.Approval.TimeoutSeconds + 5)
	defer cancel()

	qctx := &QueryContext{
		SQL:        sql,
		User:       s.user,
		ClientAddr: s.clientConn.RemoteAddr().String(),
		Database:   s.database,
	}

	decision, err := s.handler.Process(ctx, qctx)
	if decision == DecisionBlock || err != nil {
		errMsg := "query blocked by SafeBase"
		if err != nil {
			errMsg = err.Error()
		}
		sendMySQLError(s.clientConn, 1142, "42000", errMsg)
		return
	}

	writeMySQLPacketRaw(s.serverConn, pkt, 0)
	s.forwardOneResponse()
}

func (s *mysqlSession) forwardOneResponse() {
	// Forward all response packets until end of result set
	for {
		pkt, err := readMySQLPacket(s.serverConn)
		if err != nil {
			s.log.Error("read mysql server response", zap.Error(err))
			return
		}

		seqNum := pkt[len(pkt)-1] // last byte is seq num from raw packet
		_ = seqNum

		writeMySQLPacketRaw(s.clientConn, pkt, 0)

		if len(pkt) == 0 {
			return
		}

		firstByte := pkt[0]
		// OK packet (0x00) or EOF packet (0xFE) or ERR packet (0xFF)
		if firstByte == 0x00 || firstByte == 0xFE || firstByte == 0xFF {
			return
		}
	}
}

// MySQL wire protocol helpers

func readMySQLPacket(conn net.Conn) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}

	length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if length == 0 {
		return []byte{}, nil
	}

	body := make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return body, nil
}

func writeMySQLPacketRaw(conn net.Conn, body []byte, seq byte) error {
	length := len(body)
	header := []byte{
		byte(length),
		byte(length >> 8),
		byte(length >> 16),
		seq,
	}
	buf := append(header, body...)
	_, err := conn.Write(buf)
	return err
}

func parseMySQLUsername(data []byte) string {
	if len(data) < 36 {
		return "unknown"
	}
	// Skip 4 bytes caps + 4 bytes max packet + 1 byte charset + 23 bytes reserved = 32 bytes
	offset := 32
	end := offset
	for end < len(data) && data[end] != 0 {
		end++
	}
	if end <= offset {
		return "unknown"
	}
	return string(data[offset:end])
}

func sendMySQLError(conn net.Conn, code uint16, state, message string) {
	body := make([]byte, 0, 9+len(state)+len(message))
	body = append(body, 0xFF) // ERR marker
	body = append(body, byte(code), byte(code>>8))
	body = append(body, '#')
	body = append(body, []byte(state)...)
	body = append(body, []byte(message)...)

	writeMySQLPacketRaw(conn, body, 1)
}

// Silence unused import
var _ = binary.BigEndian
