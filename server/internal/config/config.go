package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
)

const (
	DefaultListenAddr     = "127.0.0.1:8080"
	DefaultDBPath         = "./data/chat.db"
	DefaultAllowedOrigins = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080"
	DefaultPoWDifficulty  = 14
	DefaultSessionTTLDays = 7
	DefaultSessionMaxDays = 30
)

// Config holds server runtime configuration loaded from environment variables.
type Config struct {
	ListenAddr             string
	DBPath                 string
	ServerPepper           []byte
	CookieSecure           bool
	AllowedOrigins         []string
	EnablePoW              bool
	PoWDifficulty          int
	SessionTTLDays         int
	SessionMaxDays         int
	InviteRegistrationCode string
	BootstrapAdminUser     string
	BootstrapAdminPass     string
	TLSCertFile            string
	TLSKeyFile             string
	AutocertDomain         string
	AutocertCacheDir       string
	HTTPRedirectAddr       string
	HTTPSPublicPort        string
}

// Load parses configuration from environment variables, applies defaults,
// generates an ephemeral 32-byte development pepper with a warning if
// CHAT_SERVER_PEPPER is unset, and validates all fields.
func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr:             envOrDefault("CHAT_LISTEN_ADDR", DefaultListenAddr),
		DBPath:                 envOrDefault("CHAT_DB_PATH", DefaultDBPath),
		CookieSecure:           false,
		AllowedOrigins:         parseCSV(envOrDefault("CHAT_ALLOWED_ORIGINS", DefaultAllowedOrigins)),
		EnablePoW:              true,
		PoWDifficulty:          DefaultPoWDifficulty,
		SessionTTLDays:         DefaultSessionTTLDays,
		SessionMaxDays:         DefaultSessionMaxDays,
		InviteRegistrationCode: strings.TrimSpace(os.Getenv("INVITE_REGISTRATION_CODE")),
		BootstrapAdminUser:     strings.TrimSpace(os.Getenv("BOOTSTRAP_ADMIN_USERNAME")),
		BootstrapAdminPass:     os.Getenv("BOOTSTRAP_ADMIN_PASSWORD"),
		TLSCertFile:            strings.TrimSpace(os.Getenv("CHAT_TLS_CERT_FILE")),
		TLSKeyFile:             strings.TrimSpace(os.Getenv("CHAT_TLS_KEY_FILE")),
		AutocertDomain:         strings.TrimSpace(os.Getenv("CHAT_AUTOCERT_DOMAIN")),
		AutocertCacheDir:       envOrDefault("CHAT_AUTOCERT_CACHE_DIR", "./certs"),
		HTTPRedirectAddr:       strings.TrimSpace(os.Getenv("CHAT_HTTP_REDIRECT_ADDR")),
		HTTPSPublicPort:        strings.TrimSpace(os.Getenv("CHAT_HTTPS_PUBLIC_PORT")),
	}

	if rawPepper := strings.TrimSpace(os.Getenv("CHAT_SERVER_PEPPER")); rawPepper != "" {
		cfg.ServerPepper = []byte(rawPepper)
	} else {
		ephemeral := make([]byte, 32)
		if _, err := rand.Read(ephemeral); err != nil {
			return nil, fmt.Errorf("generate ephemeral server pepper: %w", err)
		}
		cfg.ServerPepper = ephemeral
		log.Printf("WARN: CHAT_SERVER_PEPPER is not set; generated an ephemeral 32-byte development pepper (set CHAT_SERVER_PEPPER in production)")
	}

	if v, ok := lookupTrimmed("CHAT_COOKIE_SECURE"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid CHAT_COOKIE_SECURE %q: %w", v, err)
		}
		cfg.CookieSecure = b
	}

	if v, ok := lookupTrimmed("CHAT_ENABLE_POW"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid CHAT_ENABLE_POW %q: %w", v, err)
		}
		cfg.EnablePoW = b
	}

	if v, ok := lookupTrimmed("CHAT_POW_DIFFICULTY"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid CHAT_POW_DIFFICULTY %q: %w", v, err)
		}
		cfg.PoWDifficulty = n
	}

	if v, ok := lookupTrimmed("CHAT_SESSION_TTL_DAYS"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid CHAT_SESSION_TTL_DAYS %q: %w", v, err)
		}
		cfg.SessionTTLDays = n
	}

	if v, ok := lookupTrimmed("CHAT_SESSION_MAX_DAYS"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid CHAT_SESSION_MAX_DAYS %q: %w", v, err)
		}
		cfg.SessionMaxDays = n
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks invariants on Config, including non-empty ServerPepper.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config must not be nil")
	}
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("CHAT_LISTEN_ADDR must not be empty")
	}
	if strings.TrimSpace(c.DBPath) == "" {
		return errors.New("CHAT_DB_PATH must not be empty")
	}
	if len(c.ServerPepper) == 0 {
		return errors.New("CHAT_SERVER_PEPPER must not be empty")
	}
	if c.PoWDifficulty < 0 || c.PoWDifficulty > 32 {
		return fmt.Errorf("CHAT_POW_DIFFICULTY must be between 0 and 32, got %d", c.PoWDifficulty)
	}
	if c.SessionTTLDays <= 0 {
		return fmt.Errorf("CHAT_SESSION_TTL_DAYS must be positive, got %d", c.SessionTTLDays)
	}
	if c.SessionMaxDays < c.SessionTTLDays {
		return fmt.Errorf("CHAT_SESSION_MAX_DAYS (%d) must be >= CHAT_SESSION_TTL_DAYS (%d)", c.SessionMaxDays, c.SessionTTLDays)
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return errors.New("CHAT_TLS_CERT_FILE and CHAT_TLS_KEY_FILE must both be set or both be empty")
	}
	if c.AutocertDomain != "" && (c.TLSCertFile != "" || c.TLSKeyFile != "") {
		return errors.New("CHAT_AUTOCERT_DOMAIN cannot be combined with CHAT_TLS_CERT_FILE/CHAT_TLS_KEY_FILE")
	}
	return nil
}

// TLSEnabled reports whether native HTTPS serving (static cert or Let's Encrypt autocert) is configured.
func (c *Config) TLSEnabled() bool {
	return c.AutocertDomain != "" || (c.TLSCertFile != "" && c.TLSKeyFile != "")
}

// AutocertEnabled reports whether automatic Let's Encrypt TLS is configured.
func (c *Config) AutocertEnabled() bool {
	return c.AutocertDomain != ""
}

// EffectivePoWDifficulty returns 0 when PoW is disabled or difficulty <= 0.
func (c *Config) EffectivePoWDifficulty() int {
	if !c.EnablePoW || c.PoWDifficulty <= 0 {
		return 0
	}
	return c.PoWDifficulty
}

// IsOriginAllowed checks whether an Origin header value is in the configured allowlist.
func (c *Config) IsOriginAllowed(origin string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return false
	}
	for _, allowed := range c.AllowedOrigins {
		if allowed == origin {
			return true
		}
	}
	return false
}

func envOrDefault(key, def string) string {
	if v, ok := lookupTrimmed(key); ok {
		return v
	}
	return def
}

func lookupTrimmed(key string) (string, bool) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	return v, true
}

func parseCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
