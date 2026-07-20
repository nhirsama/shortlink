package app

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Addr                string
	DatabasePath        string
	LegacyPublicBaseURL string
	// PublicBaseURL is retained as a source-compatible alias for callers that
	// construct Config values directly. Runtime URL generation uses domains.
	PublicBaseURL   string
	AdminUsername   string
	AdminPassword   string
	SessionSecret   string
	ShortCodeSecret string
	CookieSecure    bool
	SessionTTL      time.Duration
	// CloudflareEdgeTTL is retained for source compatibility. Runtime cache
	// policy is loaded from app_settings.
	CloudflareEdgeTTL time.Duration
	// CloudflareZoneID is retained for source compatibility. Zone IDs are
	// stored per domain and this field is not used at runtime.
	CloudflareZoneID   string
	CloudflareAPIToken string
	TurnstileSiteKey   string
	TurnstileSecretKey string
	// TurnstileRequired defaults to true when configuration is loaded. It may
	// only be disabled explicitly for local development without Cloudflare.
	TurnstileRequired         bool
	TurnstileAllowedHostnames []string
	TrustedProxyCIDRs         []netip.Prefix
}

func LoadConfig() (Config, error) {
	legacyPublicBaseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("PUBLIC_BASE_URL")), "/")

	cfg := Config{
		Addr:                      envOr("ADDR", "127.0.0.1:8080"),
		DatabasePath:              envOr("DATABASE_PATH", "./data/links.db"),
		LegacyPublicBaseURL:       legacyPublicBaseURL,
		PublicBaseURL:             legacyPublicBaseURL,
		AdminUsername:             strings.TrimSpace(os.Getenv("ADMIN_USERNAME")),
		AdminPassword:             os.Getenv("ADMIN_PASSWORD"),
		SessionSecret:             os.Getenv("SESSION_SECRET"),
		ShortCodeSecret:           os.Getenv("SHORT_CODE_SECRET"),
		CookieSecure:              true,
		SessionTTL:                12 * time.Hour,
		CloudflareAPIToken:        strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN")),
		TurnstileSiteKey:          strings.TrimSpace(os.Getenv("TURNSTILE_SITE_KEY")),
		TurnstileSecretKey:        strings.TrimSpace(os.Getenv("TURNSTILE_SECRET_KEY")),
		TurnstileRequired:         true,
		TurnstileAllowedHostnames: splitCommaSeparated(os.Getenv("TURNSTILE_ALLOWED_HOSTNAMES")),
	}

	var err error
	if raw := os.Getenv("COOKIE_SECURE"); raw != "" {
		cfg.CookieSecure, err = strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("COOKIE_SECURE: %w", err)
		}
	}
	if cfg.SessionTTL, err = envDuration("SESSION_TTL", cfg.SessionTTL); err != nil {
		return Config{}, err
	}
	if raw := os.Getenv("TURNSTILE_REQUIRED"); raw != "" {
		cfg.TurnstileRequired, err = strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("TURNSTILE_REQUIRED: %w", err)
		}
	}
	if cfg.TrustedProxyCIDRs, err = parseCIDRList(os.Getenv("TRUSTED_PROXY_CIDRS")); err != nil {
		return Config{}, fmt.Errorf("TRUSTED_PROXY_CIDRS: %w", err)
	}
	cfg.TurnstileAllowedHostnames = effectiveTurnstileHostnames(cfg)

	return cfg, cfg.Validate()
}

func (c Config) Validate() error {
	if c.Addr == "" {
		return errors.New("ADDR is required")
	}
	if c.DatabasePath == "" {
		return errors.New("DATABASE_PATH is required")
	}
	legacyURL := c.LegacyPublicBaseURL
	if legacyURL == "" {
		legacyURL = c.PublicBaseURL
	}
	if legacyURL != "" {
		u, err := url.Parse(legacyURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("PUBLIC_BASE_URL must be an absolute http(s) URL without query or fragment")
		}
		if u.Path != "" && u.Path != "/" {
			return errors.New("PUBLIC_BASE_URL must not contain a path")
		}
	}
	if c.AdminUsername == "" {
		return errors.New("ADMIN_USERNAME is required")
	}
	if len(c.AdminPassword) < minimumPasswordLength || len(c.AdminPassword) > maximumPasswordLength {
		return fmt.Errorf("ADMIN_PASSWORD must contain %d to %d bytes", minimumPasswordLength, maximumPasswordLength)
	}
	if len(c.SessionSecret) < 32 {
		return errors.New("SESSION_SECRET must contain at least 32 characters")
	}
	if len(c.ShortCodeSecret) < 32 {
		return errors.New("SHORT_CODE_SECRET must contain at least 32 characters")
	}
	if c.SessionTTL <= 0 {
		return errors.New("SESSION_TTL must be positive")
	}
	if (c.TurnstileSiteKey == "") != (c.TurnstileSecretKey == "") {
		return errors.New("TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY must be set together")
	}
	if c.TurnstileRequired && c.TurnstileSecretKey == "" {
		return errors.New("Turnstile keys are required (set TURNSTILE_REQUIRED=false only for local development)")
	}
	turnstileHostnames := effectiveTurnstileHostnames(c)
	if c.TurnstileSecretKey != "" && len(turnstileHostnames) == 0 {
		return errors.New("TURNSTILE_ALLOWED_HOSTNAMES is required when Turnstile is enabled")
	}
	for _, hostname := range turnstileHostnames {
		if err := validateHostname(hostname); err != nil {
			return fmt.Errorf("TURNSTILE_ALLOWED_HOSTNAMES: %w", err)
		}
	}
	for _, prefix := range c.TrustedProxyCIDRs {
		if !prefix.IsValid() {
			return errors.New("TRUSTED_PROXY_CIDRS contains an invalid prefix")
		}
	}
	return nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(key)
	if value == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return duration, nil
}

func splitCommaSeparated(raw string) []string {
	var values []string
	for _, value := range strings.Split(raw, ",") {
		if value = strings.TrimSpace(value); value != "" {
			values = append(values, value)
		}
	}
	return values
}

func parseCIDRList(raw string) ([]netip.Prefix, error) {
	values := splitCommaSeparated(raw)
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("parse %q: %w", value, err)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func normalizeHostname(hostname string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
}

func effectiveTurnstileHostnames(cfg Config) []string {
	hostnames := make([]string, 0, len(cfg.TurnstileAllowedHostnames))
	for _, hostname := range cfg.TurnstileAllowedHostnames {
		if normalized := normalizeHostname(hostname); normalized != "" {
			hostnames = append(hostnames, normalized)
		}
	}
	return hostnames
}

func validateHostname(hostname string) error {
	normalized := normalizeHostname(hostname)
	if normalized == "" || len(normalized) > 253 || strings.ContainsAny(normalized, "/\\@: \t\r\n") {
		return fmt.Errorf("invalid hostname %q", hostname)
	}
	for _, label := range strings.Split(normalized, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname %q", hostname)
		}
		for _, character := range label {
			if !((character >= 'a' && character <= 'z') ||
				(character >= 'A' && character <= 'Z') ||
				(character >= '0' && character <= '9') || character == '-') {
				return fmt.Errorf("invalid hostname %q", hostname)
			}
		}
	}
	return nil
}
