package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/scriptmitm/scriptmitm/internal/certchain"
	"github.com/scriptmitm/scriptmitm/internal/config"
	"github.com/scriptmitm/scriptmitm/internal/flow"
	"github.com/scriptmitm/scriptmitm/internal/rules"
)

type Server struct {
	cfg      config.Config
	store    *flow.Store
	hub      *flow.Hub
	rules    *rules.Store
	engine   *rules.Engine
	certs    *certchain.Provider
	settings *settingsStore
	auth     *authManager
	mux      *http.ServeMux
	started  time.Time

	mu     sync.Mutex
	server *http.Server
}

func New(cfg config.Config, store *flow.Store, hub *flow.Hub, ruleStore *rules.Store, engine *rules.Engine, certs *certchain.Provider) *Server {
	settings, err := newSettingsStore(cfg.DataDir)
	if err != nil {
		log.Printf("warning: load console settings: %v; using defaults", err)
		settings = defaultSettingsStore(cfg.DataDir)
	}
	s := &Server{
		cfg:      cfg,
		store:    store,
		hub:      hub,
		rules:    ruleStore,
		engine:   engine,
		certs:    certs,
		settings: settings,
		auth:     newAuthManager(cfg),
		mux:      http.NewServeMux(),
		started:  time.Now(),
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return securityHeaders(s.mux)
}

func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.WebListen)
	if err != nil {
		return fmt.Errorf("listen web %s: %w", s.cfg.WebListen, err)
	}
	server := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
	s.mu.Lock()
	s.server = server
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errCh <- err
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil && runErr == nil {
		runErr = err
	}
	_ = ln.Close()
	return runErr
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	server := s.server
	s.mu.Unlock()
	if server == nil {
		return nil
	}
	return server.Shutdown(ctx)
}

func (s *Server) routes() {
	s.mux.HandleFunc("/api/login", s.auth.login)
	s.mux.HandleFunc("/api/logout", s.auth.logout)
	s.mux.HandleFunc("/api/session", s.auth.session)
	s.mux.Handle("/api/status", s.auth.require(http.HandlerFunc(s.handleStatus)))
	s.mux.Handle("/api/ca/cert", s.auth.require(http.HandlerFunc(s.handleCACert)))
	s.mux.Handle("/api/ca/mobileconfig", s.auth.require(http.HandlerFunc(s.handleCAMobileConfig)))
	s.mux.Handle("/api/settings", s.auth.require(http.HandlerFunc(s.handleSettings)))
	s.mux.Handle("/api/flows", s.auth.require(http.HandlerFunc(s.handleFlows)))
	s.mux.Handle("/api/flows/", s.auth.require(http.HandlerFunc(s.handleFlowByID)))
	s.mux.Handle("/api/devices", s.auth.require(http.HandlerFunc(s.handleDevices)))
	s.mux.Handle("/api/rules", s.auth.require(http.HandlerFunc(s.handleRules)))
	s.mux.Handle("/api/rules/", s.auth.require(http.HandlerFunc(s.handleRuleByID)))
	s.mux.Handle("/api/rules/test", s.auth.require(http.HandlerFunc(s.handleRuleTest)))
	s.mux.HandleFunc("/api/events", s.handleEvents)
	s.mux.Handle("/", s.staticHandler())
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.auth.authenticated(r) {
		writeAPIError(w, http.StatusUnauthorized, "请先登录")
		return
	}
	if !sameOriginRequest(r) {
		writeAPIError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("websocket upgrade: %v", err)
		return
	}
	s.hub.ServeWS(conn)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}
