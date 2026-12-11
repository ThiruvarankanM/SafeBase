package proxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"

	"go.uber.org/zap"

	"github.com/ThiruvarankanM/SafeBase/internal/auth"
	"github.com/ThiruvarankanM/SafeBase/internal/config"
)

const (
	mysqlCOMQuit             = 0x01
	mysqlCOMInitDB           = 0x02
	mysqlCOMQuery            = 0x03
	mysqlCOMFieldList        = 0x04
	mysqlCOMStatistics       = 0x09
	mysqlCOMChangeUser       = 0x11
	mysqlCOMStmtPrepare      = 0x16
	mysqlCOMStmtExecute      = 0x17
	mysqlCOMStmtSendLongData = 0x18
	mysqlCOMStmtClose        = 0x19
	mysqlCOMStmtFetch        = 0x1c

	mysqlMaxPacket = 1<<24 - 1

	// Capabilities the proxy hides from the client, so traffic stays plain and easy to read:
	// TLS, compression, query attributes (they prefix the SQL) and OK-instead-of-EOF.
	capCompress        = 0x00000020
	capSSL             = 0x00000800
	capDeprecateEOF    = 0x01000000
	capQueryAttributes = 0x08000000

	statusMoreResults = 0x0008
)

var errMySQLProtocol = errors.New("unexpected mysql packet")

type mysqlPacket struct {
	seq  byte
	body []byte // payload, joined across 16MB chunks
	raw  []byte // bytes exactly as read, headers included
}

type mysqlSession struct {
	client, server net.Conn
	cr, sr         *bufio.Reader
	cw, sw         *bufio.Writer
	user           *auth.User
	database       string
	handler        *Handler
	cfg            *config.Config
	log            *zap.Logger
}

func handleMySQL(clientConn net.Conn, cfg *config.Config, handler *Handler, log *zap.Logger) {
	defer clientConn.Close()

	clientAddr := clientConn.RemoteAddr().String()
	log.Info("new mysql connection", zap.String("client", clientAddr))

	serverAddr := net.JoinHostPort(cfg.Database.Host, strconv.Itoa(cfg.Database.MySQLPort))
	serverConn, err := net.Dial("tcp", serverAddr)
	if err != nil {
		log.Error("connect to mysql server", zap.Error(err), zap.String("addr", serverAddr))
		sendMySQLError(clientConn, 0, 1, "HY000", "SafeBase: cannot connect to database server")
		return
	}
	defer serverConn.Close()

	s := &mysqlSession{
		client: clientConn, server: serverConn,
		cr: bufio.NewReader(clientConn), sr: bufio.NewReader(serverConn),
		cw: bufio.NewWriter(clientConn), sw: bufio.NewWriter(serverConn),
		database: cfg.Database.Name, handler: handler, cfg: cfg, log: log,
	}

	username, err := s.handshake()
	if err != nil {
		log.Warn("mysql login failed", zap.String("client", clientAddr), zap.Error(err))
		return
	}

	s.user = &auth.User{ID: username, Username: username, Role: auth.RoleDeveloper}
	handler.auditor.LogConnect(s.user.ID, s.user.Username, string(s.user.Role), clientAddr, s.database)
	defer handler.auditor.LogDisconnect(s.user.ID, clientAddr)

	if err := s.runQueryLoop(); err != nil && !errors.Is(err, io.EOF) {
		log.Debug("mysql session ended", zap.Error(err))
	}
}

func (s *mysqlSession) handshake() (string, error) {
	greeting, err := readMySQLPacket(s.sr)
	if err != nil {
		return "", err
	}
	if len(greeting.body) > 0 && greeting.body[0] == 0xFF {
		s.cw.Write(greeting.raw)
		return "", s.cw.Flush()
	}
	if err := hideMySQLCapabilities(greeting.body); err != nil {
		return "", err
	}
	if err := writeMySQLPacket(s.cw, greeting.seq, greeting.body); err != nil {
		return "", err
	}
	if err := s.cw.Flush(); err != nil {
		return "", err
	}

	resp, err := readMySQLPacket(s.cr)
	if err != nil {
		return "", err
	}
	if len(resp.body) < 32 {
		return "", errMySQLProtocol
	}
	caps := binary.LittleEndian.Uint32(resp.body)
	if caps&capSSL != 0 {
		return "", errors.New("client asked for TLS, which SafeBase does not offer")
	}
	// Some clients keep flags the greeting hid, so clear them here too.
	binary.LittleEndian.PutUint32(resp.body, caps&^(capCompress|capDeprecateEOF|capQueryAttributes))
	if err := writeMySQLPacket(s.sw, resp.seq, resp.body); err != nil {
		return "", err
	}
	if err := s.sw.Flush(); err != nil {
		return "", err
	}
	return parseMySQLUsername(resp.body), s.authExchange()
}

// authExchange relays login packets until the server says OK or ERR.
// It covers auth switch, caching_sha2 fast auth, full auth and public-key requests.
func (s *mysqlSession) authExchange() error {
	for {
		p, err := s.relay(s.sr, s.cw)
		if err != nil {
			return err
		}
		if len(p.body) == 0 {
			return errMySQLProtocol
		}
		switch {
		case p.body[0] == 0x00:
			return s.cw.Flush()
		case p.body[0] == 0xFF:
			s.cw.Flush()
			return errors.New("server rejected login")
		case len(p.body) == 2 && p.body[0] == 0x01 && p.body[1] == 0x03:
			continue // fast auth succeeded; the server sends OK next
		}
		if err := s.cw.Flush(); err != nil {
			return err
		}
		if _, err := s.relay(s.cr, s.sw); err != nil {
			return err
		}
	}
}

func (s *mysqlSession) runQueryLoop() error {
	for {
		p, err := readMySQLPacket(s.cr)
		if err != nil {
			return err
		}
		if len(p.body) == 0 {
			return errMySQLProtocol
		}

		cmd := p.body[0]
		if cmd == mysqlCOMQuery || cmd == mysqlCOMStmtPrepare {
			if msg := s.check(string(p.body[1:])); msg != "" {
				if err := sendMySQLError(s.client, p.seq+1, 1142, "42000", msg); err != nil {
					return err
				}
				continue
			}
		}
		if cmd == mysqlCOMInitDB {
			s.database = string(p.body[1:])
		}

		if _, err := s.sw.Write(p.raw); err != nil {
			return err
		}
		if err := s.sw.Flush(); err != nil {
			return err
		}

		switch cmd {
		case mysqlCOMQuit:
			return nil
		case mysqlCOMStmtClose, mysqlCOMStmtSendLongData:
			continue // no reply
		case mysqlCOMStmtPrepare:
			err = s.relayPrepare()
		case mysqlCOMStmtFetch, mysqlCOMFieldList:
			err = s.relayUntilEOF()
		case mysqlCOMStatistics:
			_, err = s.relay(s.sr, s.cw)
		case mysqlCOMChangeUser:
			err = s.authExchange()
		default:
			err = s.relayResult()
		}
		if err != nil {
			return err
		}
		if err := s.cw.Flush(); err != nil {
			return err
		}
	}
}

// check returns an error message when the query must not run.
func (s *mysqlSession) check(sql string) string {
	ctx, cancel := contextWithTimeout(s.cfg.Approval.TimeoutSeconds + 5)
	defer cancel()
	decision, err := s.handler.Process(ctx, &QueryContext{
		SQL:        sql,
		User:       s.user,
		ClientAddr: s.client.RemoteAddr().String(),
		Database:   s.database,
	})
	if err != nil {
		return "SafeBase: " + err.Error()
	}
	if decision == DecisionBlock {
		return "SafeBase: query blocked"
	}
	return ""
}

// relayResult forwards one full reply: OK, ERR, EOF or result sets.
func (s *mysqlSession) relayResult() error {
	for {
		p, err := s.relay(s.sr, s.cw)
		if err != nil {
			return err
		}
		if len(p.body) == 0 {
			return errMySQLProtocol
		}
		switch {
		case p.body[0] == 0x00:
			if okStatus(p.body)&statusMoreResults != 0 {
				continue
			}
			return nil
		case p.body[0] == 0xFF:
			return nil
		case isEOF(p.body):
			return nil
		case p.body[0] == 0xFB:
			if err := s.relayLocalInfile(); err != nil {
				return err
			}
			continue
		}

		columns, _ := readLenEnc(p.body)
		for i := uint64(0); i < columns; i++ {
			if _, err := s.relay(s.sr, s.cw); err != nil {
				return err
			}
		}
		if err := s.relayUntilEOF(); err != nil { // end of column definitions
			return err
		}
		more, err := s.relayRows()
		if err != nil || !more {
			return err
		}
	}
}

// relayRows forwards rows and reports whether another result set follows.
func (s *mysqlSession) relayRows() (bool, error) {
	for {
		p, err := s.relay(s.sr, s.cw)
		if err != nil {
			return false, err
		}
		if len(p.body) > 0 && p.body[0] == 0xFF {
			return false, nil
		}
		if isEOF(p.body) {
			return binary.LittleEndian.Uint16(p.body[3:5])&statusMoreResults != 0, nil
		}
	}
}

func (s *mysqlSession) relayUntilEOF() error {
	for {
		p, err := s.relay(s.sr, s.cw)
		if err != nil {
			return err
		}
		if isEOF(p.body) || (len(p.body) > 0 && p.body[0] == 0xFF) {
			return nil
		}
	}
}

func (s *mysqlSession) relayPrepare() error {
	p, err := s.relay(s.sr, s.cw)
	if err != nil {
		return err
	}
	if len(p.body) < 9 || p.body[0] != 0x00 {
		return nil
	}
	columns := binary.LittleEndian.Uint16(p.body[5:7])
	params := binary.LittleEndian.Uint16(p.body[7:9])
	for _, n := range []uint16{params, columns} {
		if n == 0 {
			continue
		}
		if err := s.relayUntilEOF(); err != nil {
			return err
		}
	}
	return nil
}

// relayLocalInfile forwards the file the client sends for LOAD DATA LOCAL.
func (s *mysqlSession) relayLocalInfile() error {
	if err := s.cw.Flush(); err != nil {
		return err
	}
	for {
		p, err := s.relay(s.cr, s.sw)
		if err != nil {
			return err
		}
		if len(p.body) == 0 {
			return s.sw.Flush()
		}
	}
}

func (s *mysqlSession) relay(from *bufio.Reader, to *bufio.Writer) (*mysqlPacket, error) {
	p, err := readMySQLPacket(from)
	if err != nil {
		return nil, err
	}
	if _, err := to.Write(p.raw); err != nil {
		return nil, err
	}
	if to == s.sw {
		return p, to.Flush() // the server must answer every client packet
	}
	return p, nil
}

func readMySQLPacket(r io.Reader) (*mysqlPacket, error) {
	p := &mysqlPacket{}
	for first := true; ; first = false {
		header := make([]byte, 4)
		if _, err := io.ReadFull(r, header); err != nil {
			return nil, err
		}
		n := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		if first {
			p.seq = header[3]
		}
		p.raw = append(append(p.raw, header...), body...)
		p.body = append(p.body, body...)
		if n < mysqlMaxPacket {
			return p, nil
		}
	}
}

func writeMySQLPacket(w io.Writer, seq byte, body []byte) error {
	n := len(body)
	_, err := w.Write(append([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}, body...))
	return err
}

// hideMySQLCapabilities edits the server greeting in place.
func hideMySQLCapabilities(g []byte) error {
	if len(g) == 0 || g[0] != 10 {
		return errMySQLProtocol
	}
	i := 1
	for i < len(g) && g[i] != 0 {
		i++
	}
	i += 1 + 4 + 8 + 1 // NUL, connection id, auth data part 1, filler
	if i+7 > len(g) {
		return errMySQLProtocol
	}
	lower := binary.LittleEndian.Uint16(g[i:]) &^ uint16(capSSL|capCompress)
	binary.LittleEndian.PutUint16(g[i:], lower)
	upper := binary.LittleEndian.Uint16(g[i+5:]) &^ uint16((capDeprecateEOF|capQueryAttributes)>>16)
	binary.LittleEndian.PutUint16(g[i+5:], upper)
	return nil
}

func isEOF(b []byte) bool {
	return len(b) >= 5 && len(b) < 9 && b[0] == 0xFE
}

func okStatus(b []byte) uint16 {
	_, n1 := readLenEnc(b[1:])
	_, n2 := readLenEnc(b[1+n1:])
	i := 1 + n1 + n2
	if i+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[i:])
}

// readLenEnc reads a length-encoded integer and returns it with its size in bytes.
func readLenEnc(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] {
	case 0xFC:
		if len(b) >= 3 {
			return uint64(binary.LittleEndian.Uint16(b[1:])), 3
		}
	case 0xFD:
		if len(b) >= 4 {
			return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4
		}
	case 0xFE:
		if len(b) >= 9 {
			return binary.LittleEndian.Uint64(b[1:]), 9
		}
	default:
		return uint64(b[0]), 1
	}
	return 0, len(b)
}

func parseMySQLUsername(data []byte) string {
	// 4 bytes capabilities, 4 max packet, 1 charset, 23 reserved
	const offset = 32
	end := offset
	for end < len(data) && data[end] != 0 {
		end++
	}
	if end <= offset {
		return "unknown"
	}
	return string(data[offset:end])
}

func sendMySQLError(conn net.Conn, seq byte, code uint16, state, message string) error {
	body := []byte{0xFF, byte(code), byte(code >> 8), '#'}
	body = append(append(body, state...), message...)
	return writeMySQLPacket(conn, seq, body)
}
