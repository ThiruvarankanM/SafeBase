package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/ThiruvarankanM/SafeBase/internal/config"
)

type Server struct {
	cfg     *config.Config
	handler *Handler
	log     *zap.Logger

	pgListener    net.Listener
	mysqlListener net.Listener

	wg     sync.WaitGroup
	stopCh chan struct{}
}

func NewServer(cfg *config.Config, handler *Handler, log *zap.Logger) *Server {
	return &Server{
		cfg:     cfg,
		handler: handler,
		log:     log,
		stopCh:  make(chan struct{}),
	}
}

func (s *Server) Start(ctx context.Context) error {
	pgAddr := net.JoinHostPort(s.cfg.Proxy.Host, strconv.Itoa(s.cfg.Proxy.PostgresPort))
	mysqlAddr := net.JoinHostPort(s.cfg.Proxy.Host, strconv.Itoa(s.cfg.Proxy.MySQLPort))

	var tlsCfg *tls.Config
	if s.cfg.Proxy.TLS && s.cfg.Proxy.TLSCert != "" && s.cfg.Proxy.TLSKey != "" {
		cert, err := tls.LoadX509KeyPair(s.cfg.Proxy.TLSCert, s.cfg.Proxy.TLSKey)
		if err != nil {
			return fmt.Errorf("load TLS cert/key: %w", err)
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
		s.log.Info("TLS enabled", zap.String("cert", s.cfg.Proxy.TLSCert))
	}

	var err error
	if tlsCfg != nil {
		s.pgListener, err = tls.Listen("tcp", pgAddr, tlsCfg)
	} else {
		s.pgListener, err = net.Listen("tcp", pgAddr)
	}
	if err != nil {
		return fmt.Errorf("listen postgres %s: %w", pgAddr, err)
	}

	s.mysqlListener, err = net.Listen("tcp", mysqlAddr)
	if err != nil {
		s.pgListener.Close()
		return fmt.Errorf("listen mysql %s: %w", mysqlAddr, err)
	}

	s.log.Info("SafeBase proxy started",
		zap.String("postgres", pgAddr),
		zap.String("mysql", mysqlAddr),
		zap.String("environment", s.cfg.Environment),
		zap.Bool("tls", tlsCfg != nil),
	)

	s.wg.Add(2)
	go s.acceptLoop(s.pgListener, "postgres")
	go s.acceptLoop(s.mysqlListener, "mysql")

	// Wait for context cancellation
	<-ctx.Done()
	return s.Shutdown()
}

func (s *Server) acceptLoop(listener net.Listener, proto string) {
	defer s.wg.Done()
	defer listener.Close()

	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
				s.log.Error("accept error", zap.String("proto", proto), zap.Error(err))
				continue
			}
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			switch proto {
			case "postgres":
				handlePostgres(c, s.cfg, s.handler, s.log)
			case "mysql":
				handleMySQL(c, s.cfg, s.handler, s.log)
			}
		}(conn)
	}
}

func (s *Server) Shutdown() error {
	close(s.stopCh)
	if s.pgListener != nil {
		s.pgListener.Close()
	}
	if s.mysqlListener != nil {
		s.mysqlListener.Close()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		s.log.Warn("shutdown timed out waiting for connections to close")
	}

	s.log.Info("SafeBase proxy stopped")
	return nil
}

// contextWithTimeout creates a context with a deadline for approval waiting
func contextWithTimeout(seconds int) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), time.Duration(seconds+10)*time.Second)
}
