package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"chat-server/internal/cache"
	"chat-server/internal/config"
	"chat-server/internal/db"
	"chat-server/internal/domain"
	"chat-server/internal/httpapi"
	"chat-server/internal/repo"
	"chat-server/internal/security"
	"chat-server/internal/service"
	"chat-server/internal/ws"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)

	subcmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		subcmd = args[0]
		args = args[1:]
	}

	var err error
	switch subcmd {
	case "serve":
		err = runServe(args)
	case "init-admin":
		err = runInitAdmin(args)
	case "backup":
		err = runBackup(args)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		printUsage()
		log.Fatalf("unknown subcommand: %s", subcmd)
	}

	if err != nil {
		log.Fatalf("fatal: %v", err)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `Usage: chat-server <command> [flags]

Commands:
  serve                                      Start the HTTP/WebSocket chat server (default)
  init-admin --username <u> --password <p>   Idempotently initialize a super_admin account
  backup --out <path>                        Perform an online SQLite hot backup (VACUUM INTO)
`)
}

func buildApp(cfg *config.Config, store *db.Store) *service.App {
	clock := domain.SystemClock{}
	r := repo.New(store)
	return service.NewApp(service.Deps{
		Repo:         r,
		Cfg:          cfg,
		Clock:        clock,
		Limiter:      security.NewRateLimiter(clock),
		Challenges:   security.NewChallengeStore(cfg.EffectivePoWDifficulty(), clock),
		LoginGuard:   security.NewLoginGuard(clock),
		Sessions:     cache.NewSessionCache(),
		BannedUsers:  cache.NewBannedUserCache(),
		BannedGroups: cache.NewBannedGroupCache(),
		Tickets:      cache.NewTicketStore(clock),
		Hub:          ws.NewHub(clock),
	})
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	store, err := db.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}

	app := buildApp(cfg, store)

	bootCtx, bootCancel := context.WithTimeout(context.Background(), 30*time.Second)
	if err := app.BootstrapCaches(bootCtx); err != nil {
		bootCancel()
		_ = store.Close()
		return fmt.Errorf("bootstrap caches: %w", err)
	}

	if cfg.BootstrapAdminUser != "" && cfg.BootstrapAdminPass != "" {
		admin, created, err := app.Auth.EnsureBootstrapAdmin(bootCtx, cfg.BootstrapAdminUser, cfg.BootstrapAdminPass)
		if err != nil {
			bootCancel()
			_ = store.Close()
			return fmt.Errorf("bootstrap super_admin: %w", err)
		}
		if created {
			log.Printf("INFO bootstrap super_admin created: id=%s username=%s", admin.ID, admin.Username)
		} else {
			log.Printf("INFO bootstrap super_admin already exists (skipped): id=%s username=%s", admin.ID, admin.Username)
		}
	}
	bootCancel()

	rootCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	app.StartCleanupLoops(rootCtx, 5*time.Minute)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           httpapi.NewRouter(app),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	var certMgr *autocert.Manager
	if cfg.AutocertEnabled() {
		if err := os.MkdirAll(cfg.AutocertCacheDir, 0o700); err != nil {
			_ = store.Close()
			return fmt.Errorf("create autocert cache dir: %w", err)
		}
		certMgr = &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.AutocertDomain),
			Cache:      autocert.DirCache(cfg.AutocertCacheDir),
		}
		tlsCfg := certMgr.TLSConfig()
		tlsCfg.MinVersion = tls.VersionTLS12
		httpSrv.TLSConfig = tlsCfg
	} else if cfg.TLSEnabled() {
		httpSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	var redirectSrv *http.Server
	errCh := make(chan error, 2)

	if cfg.TLSEnabled() && cfg.HTTPRedirectAddr != "" {
		publicPort := cfg.HTTPSPublicPort
		if publicPort == "" {
			if _, p, err := net.SplitHostPort(cfg.ListenAddr); err == nil {
				publicPort = p
			}
		}
		var redirectHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := r.Host
			if cfg.AutocertEnabled() {
				host = cfg.AutocertDomain
			} else if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if publicPort != "" && publicPort != "443" {
				host = net.JoinHostPort(host, publicPort)
			}
			target := "https://" + host + r.URL.RequestURI()
			http.Redirect(w, r, target, http.StatusMovedPermanently)
		})
		if certMgr != nil {
			// Serve ACME HTTP-01 challenges first, then redirect all other HTTP traffic to HTTPS.
			redirectHandler = certMgr.HTTPHandler(redirectHandler)
		}
		redirectSrv = &http.Server{
			Addr:              cfg.HTTPRedirectAddr,
			Handler:           redirectHandler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() {
			log.Printf("INFO HTTP->HTTPS/ACME server listening on %s (target https port=%s)", cfg.HTTPRedirectAddr, publicPort)
			if err := redirectSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("http redirect server: %w", err)
			}
		}()
	}

	go func() {
		log.Printf("INFO chat-server listening on %s (tls=%v, autocert=%q, db=%s, pow_difficulty=%d, cookie_secure=%v)",
			cfg.ListenAddr, cfg.TLSEnabled(), cfg.AutocertDomain, store.Path(), cfg.EffectivePoWDifficulty(), cfg.CookieSecure)
		var listenErr error
		if cfg.AutocertEnabled() {
			listenErr = httpSrv.ListenAndServeTLS("", "")
		} else if cfg.TLSEnabled() {
			listenErr = httpSrv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			listenErr = httpSrv.ListenAndServe()
		}
		if listenErr != nil && !errors.Is(listenErr, http.ErrServerClosed) {
			errCh <- listenErr
		}
	}()

	var serveErr error
	select {
	case <-rootCtx.Done():
		log.Printf("INFO shutdown signal received; shutting down gracefully...")
	case err := <-errCh:
		if err != nil {
			serveErr = fmt.Errorf("http server error: %w", err)
		}
	}

	// Graceful shutdown order: HTTP server -> WS Hub -> SQLite WAL checkpoint -> DB close.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	if redirectSrv != nil {
		if err := redirectSrv.Shutdown(shutdownCtx); err != nil {
			log.Printf("WARN redirect server shutdown error: %v", err)
		}
	}
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("WARN http server shutdown error: %v", err)
	}
	shutdownCancel()

	app.Hub.CloseAll()

	cpCtx, cpCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := store.Checkpoint(cpCtx); err != nil {
		log.Printf("WARN sqlite wal_checkpoint error: %v", err)
	}
	cpCancel()

	if err := store.Close(); err != nil {
		log.Printf("WARN sqlite close error: %v", err)
	}

	log.Printf("INFO chat-server stopped cleanly")
	return serveErr
}

func runInitAdmin(args []string) error {
	fs := flag.NewFlagSet("init-admin", flag.ContinueOnError)
	username := fs.String("username", "", "super_admin username (3-32 chars)")
	password := fs.String("password", "", "super_admin password (8-128 chars)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	u := strings.TrimSpace(*username)
	if u == "" {
		u = cfg.BootstrapAdminUser
	}
	p := *password
	if p == "" {
		p = cfg.BootstrapAdminPass
	}
	if u == "" || p == "" {
		return errors.New("init-admin requires --username and --password (or BOOTSTRAP_ADMIN_USERNAME / BOOTSTRAP_ADMIN_PASSWORD)")
	}

	store, err := db.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	defer func() {
		cpCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = store.Checkpoint(cpCtx)
		cancel()
		_ = store.Close()
	}()

	app := buildApp(cfg, store)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	admin, created, err := app.Auth.EnsureBootstrapAdmin(ctx, u, p)
	if err != nil {
		return fmt.Errorf("init-admin failed: %w", err)
	}

	if created {
		fmt.Printf("Created super_admin: id=%s username=%s role=%s\n", admin.ID, admin.Username, admin.SystemRole)
	} else {
		fmt.Printf("Account already exists (password unchanged): id=%s username=%s role=%s\n", admin.ID, admin.Username, admin.SystemRole)
	}
	return nil
}

func runBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	outPath := fs.String("out", "", "destination path for SQLite hot backup")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*outPath) == "" {
		return errors.New("backup requires --out <path>")
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	store, err := db.Open(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	defer func() {
		_ = store.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if err := store.BackupTo(ctx, *outPath); err != nil {
		return fmt.Errorf("backup failed: %w", err)
	}
	fmt.Printf("SQLite online backup written to %s\n", *outPath)
	return nil
}
