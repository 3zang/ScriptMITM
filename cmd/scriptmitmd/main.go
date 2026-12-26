package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/scriptmitm/scriptmitm/internal/certchain"
	"github.com/scriptmitm/scriptmitm/internal/config"
	"github.com/scriptmitm/scriptmitm/internal/dataplane"
	"github.com/scriptmitm/scriptmitm/internal/flow"
	"github.com/scriptmitm/scriptmitm/internal/proxy"
	"github.com/scriptmitm/scriptmitm/internal/rules"
	"github.com/scriptmitm/scriptmitm/web"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if err := run(); err != nil {
		log.Fatalf("scriptmitmd: %v", err)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	identity, err := certchain.LoadOrCreate(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("load attacker identity: %w", err)
	}
	certProvider := certchain.NewProvider(identity)

	flowStore, err := flow.NewStore(cfg.DataDir, cfg.FlowLimit)
	if err != nil {
		return fmt.Errorf("load flow store: %w", err)
	}
	hub := flow.NewHub()

	ruleStore, err := rules.NewStore(cfg.DataDir, cfg.RuleTimeoutDefault, cfg.RuleTimeoutMax)
	if err != nil {
		return fmt.Errorf("load rule store: %w", err)
	}
	ruleEngine := rules.NewEngine(ruleStore, cfg.RuleTimeoutDefault, cfg.RuleTimeoutMax)

	if err := dataplane.Setup(cfg); err != nil {
		if cfg.StrictNetworkSetup {
			return fmt.Errorf("network setup: %w", err)
		}
		log.Printf("warning: transparent gateway setup incomplete: %v", err)
	}
	if cfg.EnableNftables {
		defer dataplane.Teardown()
	}

	proxyServer, err := proxy.New(cfg, certProvider, flowStore, hub, ruleEngine)
	if err != nil {
		return fmt.Errorf("create proxy: %w", err)
	}
	webServer := web.New(cfg, flowStore, hub, ruleStore, ruleEngine)

	webHost := cfg.ContainerIP
	if webHost == "" {
		webHost = "127.0.0.1"
	}
	log.Printf("ScriptMitm %s starting", cfg.Version)
	log.Printf("Web console: http://%s:%d (user: %s)", webHost, cfg.WebPort(), cfg.AdminUser)
	if strings.TrimSpace(os.Getenv("ADMIN_PASSWORD")) == "" {
		log.Printf("Admin password file: %s", filepath.Join(cfg.DataDir, "admin-password"))
	} else {
		log.Printf("Admin password source: ADMIN_PASSWORD environment variable")
	}
	log.Printf("Intercept clients: %s", strings.Join(cfg.InterceptClients, ", "))
	log.Printf("Transparent gateway: iface=%s ip=%s subnet=%s gateway=%s", cfg.LANIface, cfg.ContainerIP, cfg.LANSubnet, cfg.GatewayIP)
	log.Printf("Upstream certificate verification: enabled; passthrough on failure: %v", cfg.PassthroughOnFailure)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := proxyServer.Run(runCtx); err != nil {
			errCh <- fmt.Errorf("proxy server: %w", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := webServer.Run(runCtx); err != nil {
			errCh <- fmt.Errorf("web server: %w", err)
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
		log.Printf("shutdown signal received")
	case runErr = <-errCh:
		cancel()
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	_ = webServer.Shutdown(shutdownCtx)
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-shutdownCtx.Done():
		log.Printf("warning: shutdown timed out")
	}
	return runErr
}
