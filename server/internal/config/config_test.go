package config

import (
	"reflect"
	"testing"
)

func clearChatEnv(t *testing.T) {
	t.Helper()
	keys := []string{
		"CHAT_LISTEN_ADDR",
		"CHAT_DB_PATH",
		"CHAT_SERVER_PEPPER",
		"CHAT_COOKIE_SECURE",
		"CHAT_ALLOWED_ORIGINS",
		"CHAT_ENABLE_POW",
		"CHAT_POW_DIFFICULTY",
		"CHAT_SESSION_TTL_DAYS",
		"CHAT_SESSION_MAX_DAYS",
		"INVITE_REGISTRATION_CODE",
		"BOOTSTRAP_ADMIN_USERNAME",
		"BOOTSTRAP_ADMIN_PASSWORD",
	}
	for _, k := range keys {
		t.Setenv(k, "")
	}
}

func TestLoadDefaultsAndEphemeralPepper(t *testing.T) {
	clearChatEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.ListenAddr != DefaultListenAddr {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, DefaultListenAddr)
	}
	if cfg.DBPath != DefaultDBPath {
		t.Errorf("DBPath = %q, want %q", cfg.DBPath, DefaultDBPath)
	}
	if len(cfg.ServerPepper) != 32 {
		t.Errorf("auto-generated ServerPepper length = %d, want 32", len(cfg.ServerPepper))
	}
	if cfg.CookieSecure {
		t.Errorf("CookieSecure = true, want false")
	}
	wantOrigins := []string{
		"http://localhost:5173",
		"http://127.0.0.1:5173",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
	}
	if !reflect.DeepEqual(cfg.AllowedOrigins, wantOrigins) {
		t.Errorf("AllowedOrigins = %v, want %v", cfg.AllowedOrigins, wantOrigins)
	}
	if !cfg.EnablePoW {
		t.Errorf("EnablePoW = false, want true")
	}
	if cfg.PoWDifficulty != DefaultPoWDifficulty {
		t.Errorf("PoWDifficulty = %d, want %d", cfg.PoWDifficulty, DefaultPoWDifficulty)
	}
	if cfg.EffectivePoWDifficulty() != DefaultPoWDifficulty {
		t.Errorf("EffectivePoWDifficulty() = %d, want %d", cfg.EffectivePoWDifficulty(), DefaultPoWDifficulty)
	}
	if cfg.SessionTTLDays != 7 || cfg.SessionMaxDays != 30 {
		t.Errorf("Session days = (%d, %d), want (7, 30)", cfg.SessionTTLDays, cfg.SessionMaxDays)
	}
}

func TestLoadEnvOverrides(t *testing.T) {
	clearChatEnv(t)
	t.Setenv("CHAT_LISTEN_ADDR", "0.0.0.0:9090")
	t.Setenv("CHAT_DB_PATH", "/var/lib/chat/prod.db")
	t.Setenv("CHAT_SERVER_PEPPER", "super-secret-pepper-value-32-bytes!!")
	t.Setenv("CHAT_COOKIE_SECURE", "true")
	t.Setenv("CHAT_ALLOWED_ORIGINS", " https://chat.internal , https://admin.internal , ")
	t.Setenv("CHAT_ENABLE_POW", "false")
	t.Setenv("CHAT_POW_DIFFICULTY", "16")
	t.Setenv("CHAT_SESSION_TTL_DAYS", "3")
	t.Setenv("CHAT_SESSION_MAX_DAYS", "14")
	t.Setenv("INVITE_REGISTRATION_CODE", "team-2026")
	t.Setenv("BOOTSTRAP_ADMIN_USERNAME", "rootadmin")
	t.Setenv("BOOTSTRAP_ADMIN_PASSWORD", "Str0ngPass!123")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.ListenAddr != "0.0.0.0:9090" {
		t.Errorf("ListenAddr = %q", cfg.ListenAddr)
	}
	if cfg.DBPath != "/var/lib/chat/prod.db" {
		t.Errorf("DBPath = %q", cfg.DBPath)
	}
	if string(cfg.ServerPepper) != "super-secret-pepper-value-32-bytes!!" {
		t.Errorf("ServerPepper mismatch")
	}
	if !cfg.CookieSecure {
		t.Errorf("CookieSecure = false, want true")
	}
	if !cfg.IsOriginAllowed("https://chat.internal") || !cfg.IsOriginAllowed("https://admin.internal") || cfg.IsOriginAllowed("https://evil.example") {
		t.Errorf("IsOriginAllowed behavior unexpected for %v", cfg.AllowedOrigins)
	}
	if cfg.EnablePoW {
		t.Errorf("EnablePoW = true, want false")
	}
	if cfg.EffectivePoWDifficulty() != 0 {
		t.Errorf("EffectivePoWDifficulty() = %d, want 0 when EnablePoW=false", cfg.EffectivePoWDifficulty())
	}
	if cfg.SessionTTLDays != 3 || cfg.SessionMaxDays != 14 {
		t.Errorf("Session days = (%d, %d), want (3, 14)", cfg.SessionTTLDays, cfg.SessionMaxDays)
	}
	if cfg.InviteRegistrationCode != "team-2026" {
		t.Errorf("InviteRegistrationCode = %q", cfg.InviteRegistrationCode)
	}
	if cfg.BootstrapAdminUser != "rootadmin" || cfg.BootstrapAdminPass != "Str0ngPass!123" {
		t.Errorf("BootstrapAdmin credentials mismatch")
	}
}

func TestConfigValidation(t *testing.T) {
	base := func() *Config {
		return &Config{
			ListenAddr:     "127.0.0.1:8080",
			DBPath:         "./data/chat.db",
			ServerPepper:   []byte("test-pepper"),
			EnablePoW:      true,
			PoWDifficulty:  0,
			SessionTTLDays: 7,
			SessionMaxDays: 30,
		}
	}

	if err := base().Validate(); err != nil {
		t.Fatalf("valid config failed Validate(): %v", err)
	}
	if base().EffectivePoWDifficulty() != 0 {
		t.Errorf("PoWDifficulty=0 should yield EffectivePoWDifficulty=0")
	}

	c := base()
	c.ServerPepper = nil
	if err := c.Validate(); err == nil {
		t.Errorf("expected error for empty ServerPepper")
	}

	c = base()
	c.PoWDifficulty = -1
	if err := c.Validate(); err == nil {
		t.Errorf("expected error for negative PoWDifficulty")
	}

	c = base()
	c.SessionMaxDays = 5
	if err := c.Validate(); err == nil {
		t.Errorf("expected error when SessionMaxDays < SessionTTLDays")
	}

	clearChatEnv(t)
	t.Setenv("CHAT_POW_DIFFICULTY", "not-a-number")
	if _, err := Load(); err == nil {
		t.Errorf("expected error for non-integer CHAT_POW_DIFFICULTY")
	}
}
