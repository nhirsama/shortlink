package app

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Addr               string
	DatabasePath       string
	PublicBaseURL      string
	AdminUsername      string
	AdminPassword      string
	SessionSecret      string
	ShortCodeSecret    string
	CookieSecure       bool
	SessionTTL         time.Duration
	CloudflareEdgeTTL  time.Duration
	CloudflareZoneID   string
	CloudflareAPIToken string
}

func LoadConfig() (Config, error) {
	publicBaseURL := strings.TrimRight(os.Getenv("PUBLIC_BASE_URL"), "/")
	secureDefault := strings.HasPrefix(publicBaseURL, "https://")

	cfg := Config{
		Addr:               envOr("ADDR", "127.0.0.1:8080"),
		DatabasePath:       envOr("DATABASE_PATH", "./data/links.db"),
		PublicBaseURL:      publicBaseURL,
		AdminUsername:      os.Getenv("ADMIN_USERNAME"),
		AdminPassword:      os.Getenv("ADMIN_PASSWORD"),
		SessionSecret:      os.Getenv("SESSION_SECRET"),
		ShortCodeSecret:    os.Getenv("SHORT_CODE_SECRET"),
		CookieSecure:       secureDefault,
		SessionTTL:         12 * time.Hour,
		CloudflareEdgeTTL:  5 * time.Minute,
		CloudflareZoneID:   os.Getenv("CLOUDFLARE_ZONE_ID"),
		CloudflareAPIToken: os.Getenv("CLOUDFLARE_API_TOKEN"),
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
	if cfg.CloudflareEdgeTTL, err = envDuration("CF_EDGE_TTL", cfg.CloudflareEdgeTTL); err != nil {
		return Config{}, err
	}

	return cfg, cfg.Validate()
}

func (c Config) Validate() error {
	if c.Addr == "" {
		return errors.New("ADDR is required")
	}
	if c.DatabasePath == "" {
		return errors.New("DATABASE_PATH is required")
	}
	u, err := url.Parse(c.PublicBaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("PUBLIC_BASE_URL must be an absolute http(s) URL without query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return errors.New("PUBLIC_BASE_URL must not contain a path")
	}
	if c.AdminUsername == "" {
		return errors.New("ADMIN_USERNAME is required")
	}
	if len(c.AdminPassword) < 8 {
		return errors.New("ADMIN_PASSWORD must contain at least 8 characters")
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
	if c.CloudflareEdgeTTL < 0 {
		return errors.New("CF_EDGE_TTL must not be negative")
	}
	if (c.CloudflareZoneID == "") != (c.CloudflareAPIToken == "") {
		return errors.New("CLOUDFLARE_ZONE_ID and CLOUDFLARE_API_TOKEN must be set together")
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
