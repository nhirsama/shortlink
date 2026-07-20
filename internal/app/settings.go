package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	settingRegistrationEnabled      = "registration_enabled"
	settingGlobalRatePerMinute      = "rate_limit_global_per_minute"
	settingLoginRatePerMinute       = "rate_limit_login_per_minute"
	settingRegisterRatePerHour      = "rate_limit_register_per_hour"
	settingLinkCreateRatePerMinute  = "rate_limit_link_create_per_minute"
	settingWriteRatePerMinute       = "rate_limit_write_per_minute"
	settingCleanupHour              = "cleanup_hour"
	settingCloudflareEdgeTTLSeconds = "cloudflare_edge_ttl_seconds"
	settingProxyRouteAllowedCIDRs   = "proxy_route_allowed_cidrs"
	settingURLSafetyEnabled         = "url_safety_enabled"
	settingURLSafetyFailClosed      = "url_safety_fail_closed"
	settingURLSafetyBlockPrivate    = "url_safety_block_private_hosts"
	settingURLSafetyBlockedHosts    = "url_safety_blocked_hosts"
	settingURLSafetyGoogleAPIKey    = "url_safety_google_api_key"
	settingURLSafetyURLHausEnabled  = "url_safety_urlhaus_enabled"
	settingURLSafetyURLHausAuthKey  = "url_safety_urlhaus_auth_key"
	settingURLSafetyKeyConfigured   = "url_safety_google_api_key_configured"
	settingURLSafetyURLHausKeySet   = "url_safety_urlhaus_auth_key_configured"
	defaultGlobalRatePerMinute      = 120
	defaultLoginRatePerMinute       = 5
	defaultRegisterRatePerHour      = 5
	defaultLinkCreateRatePerMinute  = 10
	defaultWriteRatePerMinute       = 30
	defaultCleanupHour              = 0
	defaultCloudflareEdgeTTLSeconds = 300
	maximumURLSafetySecretLength    = 2048
)

type runtimeSettings struct {
	RegistrationEnabled        bool
	GlobalRatePerMinute        int
	LoginRatePerMinute         int
	RegisterRatePerHour        int
	LinkCreateRatePerMinute    int
	WriteRatePerMinute         int
	CleanupHour                int
	CloudflareEdgeTTL          time.Duration
	ProxyRouteAllowedCIDRs     []netip.Prefix
	ProxyRouteAllowedRaw       string
	URLSafetyEnabled           bool
	URLSafetyFailClosed        bool
	URLSafetyBlockPrivateHosts bool
	URLSafetyBlockedHosts      []string
	URLSafetyBlockedHostsRaw   string
	URLSafetyGoogleAPIKey      string
	URLSafetyURLHausEnabled    bool
	URLSafetyURLHausAuthKey    string
}

func defaultRuntimeSettings() runtimeSettings {
	return runtimeSettings{
		RegistrationEnabled:        true,
		GlobalRatePerMinute:        defaultGlobalRatePerMinute,
		LoginRatePerMinute:         defaultLoginRatePerMinute,
		RegisterRatePerHour:        defaultRegisterRatePerHour,
		LinkCreateRatePerMinute:    defaultLinkCreateRatePerMinute,
		WriteRatePerMinute:         defaultWriteRatePerMinute,
		CleanupHour:                defaultCleanupHour,
		CloudflareEdgeTTL:          defaultCloudflareEdgeTTLSeconds * time.Second,
		URLSafetyEnabled:           true,
		URLSafetyFailClosed:        true,
		URLSafetyBlockPrivateHosts: true,
		URLSafetyURLHausEnabled:    false,
	}
}

func readRuntimeSettings(ctx context.Context, store *Store) (runtimeSettings, error) {
	values, err := store.GetSettings(ctx)
	if err != nil {
		return runtimeSettings{}, err
	}
	settings := defaultRuntimeSettings()
	for key, value := range values {
		if err := settings.set(key, value); err != nil {
			return runtimeSettings{}, err
		}
	}
	if err := settings.validate(); err != nil {
		return runtimeSettings{}, err
	}
	return settings, nil
}

func (s *runtimeSettings) set(key, value string) error {
	switch key {
	case settingRegistrationEnabled:
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		s.RegistrationEnabled = parsed
	case settingGlobalRatePerMinute:
		return setRateSetting(key, value, &s.GlobalRatePerMinute)
	case settingLoginRatePerMinute:
		return setRateSetting(key, value, &s.LoginRatePerMinute)
	case settingRegisterRatePerHour:
		return setRateSetting(key, value, &s.RegisterRatePerHour)
	case settingLinkCreateRatePerMinute:
		return setRateSetting(key, value, &s.LinkCreateRatePerMinute)
	case settingWriteRatePerMinute:
		return setRateSetting(key, value, &s.WriteRatePerMinute)
	case settingCleanupHour:
		return setBoundedSetting(key, value, 0, 23, &s.CleanupHour)
	case settingCloudflareEdgeTTLSeconds:
		var seconds int
		if err := setBoundedSetting(key, value, 0, 86400, &seconds); err != nil {
			return err
		}
		s.CloudflareEdgeTTL = time.Duration(seconds) * time.Second
	case settingProxyRouteAllowedCIDRs:
		normalized, prefixes, err := normalizeProxyRouteAllowedCIDRs(value)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		s.ProxyRouteAllowedRaw = normalized
		s.ProxyRouteAllowedCIDRs = prefixes
	case settingURLSafetyEnabled:
		return setBooleanSetting(key, value, &s.URLSafetyEnabled)
	case settingURLSafetyFailClosed:
		return setBooleanSetting(key, value, &s.URLSafetyFailClosed)
	case settingURLSafetyBlockPrivate:
		return setBooleanSetting(key, value, &s.URLSafetyBlockPrivateHosts)
	case settingURLSafetyBlockedHosts:
		normalized, hosts, err := normalizeURLSafetyBlockedHosts(value)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		s.URLSafetyBlockedHostsRaw = normalized
		s.URLSafetyBlockedHosts = hosts
	case settingURLSafetyGoogleAPIKey:
		normalized, err := normalizeGoogleSafeBrowsingAPIKey(value)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		s.URLSafetyGoogleAPIKey = normalized
	case settingURLSafetyURLHausEnabled:
		return setBooleanSetting(key, value, &s.URLSafetyURLHausEnabled)
	case settingURLSafetyURLHausAuthKey:
		normalized, err := normalizeURLSafetySecret(value, "URLhaus Auth-Key")
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		s.URLSafetyURLHausAuthKey = normalized
	}
	return nil
}

func setBooleanSetting(key, value string, destination *bool) error {
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	*destination = parsed
	return nil
}

func normalizeGoogleSafeBrowsingAPIKey(value string) (string, error) {
	return normalizeURLSafetySecret(value, "Google Safe Browsing API key")
}

func normalizeURLSafetySecret(value, name string) (string, error) {
	if len(value) > maximumURLSafetySecretLength || strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("%s is invalid", name)
	}
	return strings.TrimSpace(value), nil
}

func normalizeURLSafetyBlockedHosts(raw string) (string, []string, error) {
	if len(raw) > 8192 {
		return "", nil, errors.New("URL safety host list is too long")
	}
	values := strings.FieldsFunc(raw, func(character rune) bool {
		return character == ',' || character == '\n' || character == '\r' ||
			character == '\t' || character == ' '
	})
	if len(values) > 256 {
		return "", nil, errors.New("URL safety host list contains too many entries")
	}
	hosts := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		value = strings.TrimSpace(strings.TrimPrefix(value, "*."))
		value = strings.TrimPrefix(value, ".")
		value = strings.TrimSuffix(strings.ToLower(value), ".")
		if value == "" || strings.ContainsAny(value, "/?#@") {
			return "", nil, fmt.Errorf("invalid blocked host %q", value)
		}
		if address, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
			value = canonicalURLSafetyAddress(address)
		} else if strings.Contains(value, ":") || !validHostnamePart(value) {
			return "", nil, fmt.Errorf("invalid blocked host %q", value)
		}
		if seen[value] {
			continue
		}
		seen[value] = true
		hosts = append(hosts, value)
	}
	return strings.Join(hosts, ","), hosts, nil
}

func normalizeProxyRouteAllowedCIDRs(raw string) (string, []netip.Prefix, error) {
	if len(raw) > 4096 {
		return "", nil, errors.New("proxy route CIDR list is too long")
	}
	values := strings.FieldsFunc(raw, func(character rune) bool {
		return character == ',' || character == '\n' || character == '\r' ||
			character == '\t' || character == ' '
	})
	if len(values) > 64 {
		return "", nil, errors.New("proxy route CIDR list contains too many entries")
	}

	prefixes := make([]netip.Prefix, 0, len(values))
	normalized := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			address, addressErr := netip.ParseAddr(value)
			if addressErr != nil {
				return "", nil, fmt.Errorf("parse %q: %w", value, err)
			}
			address = address.Unmap().WithZone("")
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		prefix = prefix.Masked()
		key := prefix.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		prefixes = append(prefixes, prefix)
		normalized = append(normalized, key)
	}
	return strings.Join(normalized, ","), prefixes, nil
}

func setRateSetting(key, value string, destination *int) error {
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 0 || parsed > 1_000_000 {
		return fmt.Errorf("%s must be between 0 and 1000000", key)
	}
	*destination = parsed
	return nil
}

func setBoundedSetting(key, value string, minimum, maximum int, destination *int) error {
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < minimum || parsed > maximum {
		return fmt.Errorf("%s must be between %d and %d", key, minimum, maximum)
	}
	*destination = parsed
	return nil
}

func (s runtimeSettings) validate() error {
	if s.GlobalRatePerMinute < 0 || s.LoginRatePerMinute < 0 || s.RegisterRatePerHour < 0 ||
		s.LinkCreateRatePerMinute < 0 || s.WriteRatePerMinute < 0 {
		return errors.New("rate limits must not be negative")
	}
	if s.CleanupHour < 0 || s.CleanupHour > 23 {
		return errors.New("cleanup hour is invalid")
	}
	if s.CloudflareEdgeTTL < 0 || s.CloudflareEdgeTTL > 24*time.Hour {
		return errors.New("Cloudflare edge TTL is invalid")
	}
	for _, prefix := range s.ProxyRouteAllowedCIDRs {
		if !prefix.IsValid() {
			return errors.New("proxy route CIDR is invalid")
		}
	}
	for _, host := range s.URLSafetyBlockedHosts {
		if strings.TrimSpace(host) == "" {
			return errors.New("URL safety blocked host is invalid")
		}
	}
	if _, err := normalizeGoogleSafeBrowsingAPIKey(s.URLSafetyGoogleAPIKey); err != nil {
		return err
	}
	if _, err := normalizeURLSafetySecret(s.URLSafetyURLHausAuthKey, "URLhaus Auth-Key"); err != nil {
		return err
	}
	if s.URLSafetyURLHausEnabled && s.URLSafetyURLHausAuthKey == "" {
		return errURLHausAuthKeyRequired
	}
	return nil
}

var errURLHausAuthKeyRequired = errors.New("URLhaus Auth-Key is required when URLhaus is enabled")

func (s *server) runtimeSettings() runtimeSettings {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.settings
}

func (s *server) refreshRuntimeSettings(ctx context.Context) error {
	settings, err := readRuntimeSettings(ctx, s.store)
	if err != nil {
		return err
	}
	checker, err := newURLSafetyChecker(settings)
	if err != nil {
		return err
	}
	s.settingsMu.Lock()
	s.settings = settings
	s.urlSafety = checker
	s.settingsMu.Unlock()
	return nil
}

func (s *server) urlSafetyRuntime() (runtimeSettings, urlSafetyChecker) {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.settings, s.urlSafety
}

func settingValuesFromRuntime(settings runtimeSettings) map[string]string {
	return map[string]string{
		settingRegistrationEnabled:      strconv.FormatBool(settings.RegistrationEnabled),
		settingGlobalRatePerMinute:      strconv.Itoa(settings.GlobalRatePerMinute),
		settingLoginRatePerMinute:       strconv.Itoa(settings.LoginRatePerMinute),
		settingRegisterRatePerHour:      strconv.Itoa(settings.RegisterRatePerHour),
		settingLinkCreateRatePerMinute:  strconv.Itoa(settings.LinkCreateRatePerMinute),
		settingWriteRatePerMinute:       strconv.Itoa(settings.WriteRatePerMinute),
		settingCleanupHour:              strconv.Itoa(settings.CleanupHour),
		settingCloudflareEdgeTTLSeconds: strconv.Itoa(int(settings.CloudflareEdgeTTL.Seconds())),
		settingProxyRouteAllowedCIDRs:   settings.ProxyRouteAllowedRaw,
		settingURLSafetyEnabled:         strconv.FormatBool(settings.URLSafetyEnabled),
		settingURLSafetyFailClosed:      strconv.FormatBool(settings.URLSafetyFailClosed),
		settingURLSafetyBlockPrivate:    strconv.FormatBool(settings.URLSafetyBlockPrivateHosts),
		settingURLSafetyBlockedHosts:    settings.URLSafetyBlockedHostsRaw,
		settingURLSafetyURLHausEnabled:  strconv.FormatBool(settings.URLSafetyURLHausEnabled),
	}
}

func booleanSetting(key string) bool {
	switch key {
	case settingRegistrationEnabled, settingURLSafetyEnabled, settingURLSafetyFailClosed,
		settingURLSafetyBlockPrivate, settingURLSafetyURLHausEnabled:
		return true
	default:
		return false
	}
}

func stringSetting(key string) bool {
	switch key {
	case settingProxyRouteAllowedCIDRs, settingURLSafetyBlockedHosts, settingURLSafetyGoogleAPIKey,
		settingURLSafetyURLHausAuthKey:
		return true
	default:
		return false
	}
}

func (s *server) edgeTTL() time.Duration {
	return s.runtimeSettings().CloudflareEdgeTTL
}

const cleanupSettingsPollInterval = time.Minute

// cleanupDue reports whether the configured cleanup window has been reached
// for a local calendar day that has not already been attempted. Keeping the
// last attempt in memory gives the scheduler a strict once-per-day bound,
// including when the initial startup cleanup happens before the configured
// hour.
func cleanupDue(now, lastAttempt time.Time, cleanupHour int) bool {
	if cleanupHour < 0 || cleanupHour > 23 {
		return false
	}
	if now.IsZero() || (!lastAttempt.IsZero() && sameLocalDate(now, lastAttempt)) {
		return false
	}
	return now.Hour() >= cleanupHour
}

func sameLocalDate(left, right time.Time) bool {
	right = right.In(left.Location())
	leftYear, leftMonth, leftDay := left.Date()
	rightYear, rightMonth, rightDay := right.Date()
	return leftYear == rightYear && leftMonth == rightMonth && leftDay == rightDay
}

// RunExpiredLinkCleanup performs an immediate cleanup and then runs once at
// the configured local hour each day. Settings are polled every minute rather
// than sleeping until a previously calculated deadline, so an administrator
// can move the cleanup window without waiting for the old deadline or a
// restart.
func RunExpiredLinkCleanup(ctx context.Context, store *Store, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	cleanup := func(now time.Time) {
		count, err := store.DeleteExpiredLinks(ctx, now)
		if err != nil {
			logger.Error("delete expired links", "error", err)
			return
		}
		if count > 0 {
			logger.Info("deleted expired links", "count", count)
		}
	}

	// Startup cleanup is intentional. It also counts as today's attempt so a
	// process started before the configured hour cannot run twice on that day.
	lastAttempt := time.Now()
	cleanup(lastAttempt)

	ticker := time.NewTicker(cleanupSettingsPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			settings, err := readRuntimeSettings(ctx, store)
			if err != nil {
				logger.Error("read cleanup settings", "error", err)
				continue
			}
			if cleanupDue(now, lastAttempt, settings.CleanupHour) {
				lastAttempt = now
				cleanup(now)
			}
		}
	}
}
