package app

import (
	"net/netip"
	"testing"
	"time"
)

func TestLoadConfigOptionalLegacyURL(t *testing.T) {
	setRequiredConfigEnvironment(t)
	t.Setenv("PUBLIC_BASE_URL", "")
	t.Setenv("COOKIE_SECURE", "")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.LegacyPublicBaseURL != "" {
		t.Fatalf("LegacyPublicBaseURL = %q, want empty", cfg.LegacyPublicBaseURL)
	}
	if !cfg.CookieSecure {
		t.Fatal("CookieSecure = false, want secure default without a legacy URL")
	}
	if len(cfg.TurnstileAllowedHostnames) != 0 {
		t.Fatalf("TurnstileAllowedHostnames = %v, want empty", cfg.TurnstileAllowedHostnames)
	}
}

func TestLoadConfigTurnstileAndTrustedProxies(t *testing.T) {
	setRequiredConfigEnvironment(t)
	t.Setenv("PUBLIC_BASE_URL", "https://Links.Example.test/")
	t.Setenv("TURNSTILE_SITE_KEY", "site-key")
	t.Setenv("TURNSTILE_SECRET_KEY", "secret-key")
	t.Setenv("TURNSTILE_ALLOWED_HOSTNAMES", "Links.Example.test")
	t.Setenv("TRUSTED_PROXY_CIDRS", "10.0.0.9/8, 2001:db8::1/32")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got, want := cfg.LegacyPublicBaseURL, "https://Links.Example.test"; got != want {
		t.Fatalf("LegacyPublicBaseURL = %q, want %q", got, want)
	}
	if len(cfg.TurnstileAllowedHostnames) != 1 || cfg.TurnstileAllowedHostnames[0] != "links.example.test" {
		t.Fatalf("TurnstileAllowedHostnames = %v", cfg.TurnstileAllowedHostnames)
	}
	wantPrefixes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if len(cfg.TrustedProxyCIDRs) != len(wantPrefixes) {
		t.Fatalf("TrustedProxyCIDRs = %v", cfg.TrustedProxyCIDRs)
	}
	for index, want := range wantPrefixes {
		if cfg.TrustedProxyCIDRs[index] != want {
			t.Errorf("TrustedProxyCIDRs[%d] = %v, want %v", index, cfg.TrustedProxyCIDRs[index], want)
		}
	}
}

func TestLoadConfigRejectsInvalidSecurityConfiguration(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(*testing.T)
	}{
		{
			name: "Turnstile key pair",
			prepare: func(t *testing.T) {
				t.Setenv("TURNSTILE_SITE_KEY", "site-key")
				t.Setenv("TURNSTILE_SECRET_KEY", "")
			},
		},
		{
			name: "Turnstile hostname",
			prepare: func(t *testing.T) {
				t.Setenv("PUBLIC_BASE_URL", "")
				t.Setenv("TURNSTILE_SITE_KEY", "site-key")
				t.Setenv("TURNSTILE_SECRET_KEY", "secret-key")
				t.Setenv("TURNSTILE_ALLOWED_HOSTNAMES", "")
			},
		},
		{
			name: "trusted proxy CIDR",
			prepare: func(t *testing.T) {
				t.Setenv("TRUSTED_PROXY_CIDRS", "not-a-prefix")
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			setRequiredConfigEnvironment(t)
			test.prepare(t)
			if _, err := LoadConfig(); err == nil {
				t.Fatal("LoadConfig succeeded, want an error")
			}
		})
	}
}

func TestLoadConfigRequiresTurnstileByDefault(t *testing.T) {
	setRequiredConfigEnvironment(t)
	t.Setenv("TURNSTILE_REQUIRED", "true")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("LoadConfig succeeded without required Turnstile keys")
	}
}

func TestConfigTurnstileExplicitHostnameForDirectValues(t *testing.T) {
	cfg := Config{
		Addr:                      "127.0.0.1:8080",
		DatabasePath:              "test.db",
		PublicBaseURL:             "https://Short.Example.test/",
		AdminUsername:             "admin",
		AdminPassword:             "admin-password",
		SessionSecret:             "12345678901234567890123456789012",
		ShortCodeSecret:           "abcdefghijklmnopqrstuvwxyz123456",
		TurnstileSiteKey:          "site",
		TurnstileSecretKey:        "secret",
		TurnstileRequired:         true,
		TurnstileAllowedHostnames: []string{"Short.Example.test"},
		SessionTTL:                time.Hour,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Config.Validate: %v", err)
	}
	if got := effectiveTurnstileHostnames(cfg); len(got) != 1 || got[0] != "short.example.test" {
		t.Fatalf("effective Turnstile hostnames = %v", got)
	}
}

func setRequiredConfigEnvironment(t *testing.T) {
	t.Helper()
	t.Setenv("ADDR", "127.0.0.1:8080")
	t.Setenv("DATABASE_PATH", "test.db")
	t.Setenv("PUBLIC_BASE_URL", "https://short.example.test")
	t.Setenv("ADMIN_USERNAME", "admin")
	t.Setenv("ADMIN_PASSWORD", "admin-password")
	t.Setenv("SESSION_SECRET", "12345678901234567890123456789012")
	t.Setenv("SHORT_CODE_SECRET", "abcdefghijklmnopqrstuvwxyz123456")
	t.Setenv("COOKIE_SECURE", "")
	t.Setenv("SESSION_TTL", "")
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	t.Setenv("TURNSTILE_SITE_KEY", "")
	t.Setenv("TURNSTILE_SECRET_KEY", "")
	t.Setenv("TURNSTILE_REQUIRED", "false")
	t.Setenv("TURNSTILE_ALLOWED_HOSTNAMES", "")
	t.Setenv("TRUSTED_PROXY_CIDRS", "")
}
