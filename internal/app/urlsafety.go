package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	defaultGoogleSafeBrowsingEndpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
	defaultURLHausEndpoint            = "https://urlhaus-api.abuse.ch/v1/url/"
	maximumURLSafetyResponse          = 64 << 10
	urlSafetyRequestTimeout           = 5 * time.Second
)

type urlSafetyVerdict struct {
	Unsafe   bool
	Provider string
	Threats  []string
}

type urlSafetyChecker interface {
	Check(ctx context.Context, target string) (urlSafetyVerdict, error)
}

type noopURLSafetyChecker struct{}

func (noopURLSafetyChecker) Check(context.Context, string) (urlSafetyVerdict, error) {
	return urlSafetyVerdict{}, nil
}

type compositeURLSafetyChecker struct {
	checkers []urlSafetyChecker
}

type urlSafetyCheckResult struct {
	verdict urlSafetyVerdict
	err     error
}

func (c *compositeURLSafetyChecker) Check(ctx context.Context, target string) (urlSafetyVerdict, error) {
	if len(c.checkers) == 0 {
		return urlSafetyVerdict{}, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan urlSafetyCheckResult, len(c.checkers))
	for _, checker := range c.checkers {
		checker := checker
		go func() {
			verdict, err := checker.Check(ctx, target)
			results <- urlSafetyCheckResult{verdict: verdict, err: err}
		}()
	}

	var checkErrors []error
	for range c.checkers {
		result := <-results
		if result.verdict.Unsafe {
			cancel()
			return result.verdict, nil
		}
		if result.err != nil {
			checkErrors = append(checkErrors, result.err)
		}
	}
	if len(checkErrors) > 0 {
		return urlSafetyVerdict{}, errors.Join(checkErrors...)
	}
	return urlSafetyVerdict{}, nil
}

func newURLSafetyChecker(settings runtimeSettings) (urlSafetyChecker, error) {
	checkers := make([]urlSafetyChecker, 0, 2)
	if settings.URLSafetyGoogleAPIKey != "" {
		checker, err := newGoogleSafeBrowsingChecker(settings.URLSafetyGoogleAPIKey, nil, defaultGoogleSafeBrowsingEndpoint)
		if err != nil {
			return nil, err
		}
		checkers = append(checkers, checker)
	}
	if settings.URLSafetyURLHausEnabled {
		checker, err := newURLHausChecker(settings.URLSafetyURLHausAuthKey, nil, defaultURLHausEndpoint)
		if err != nil {
			return nil, err
		}
		checkers = append(checkers, checker)
	}
	if len(checkers) == 0 {
		return noopURLSafetyChecker{}, nil
	}
	return &compositeURLSafetyChecker{checkers: checkers}, nil
}

func newURLSafetyHTTPClient() *http.Client {
	return &http.Client{
		Timeout: urlSafetyRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type googleSafeBrowsingChecker struct {
	apiKey   string
	client   *http.Client
	endpoint string
}

type googleSafeBrowsingRequest struct {
	Client     googleSafeBrowsingClient     `json:"client"`
	ThreatInfo googleSafeBrowsingThreatInfo `json:"threatInfo"`
}

type googleSafeBrowsingClient struct {
	ClientID      string `json:"clientId"`
	ClientVersion string `json:"clientVersion"`
}

type googleSafeBrowsingThreatInfo struct {
	ThreatTypes      []string                        `json:"threatTypes"`
	PlatformTypes    []string                        `json:"platformTypes"`
	ThreatEntryTypes []string                        `json:"threatEntryTypes"`
	ThreatEntries    []googleSafeBrowsingThreatEntry `json:"threatEntries"`
}

type googleSafeBrowsingThreatEntry struct {
	URL string `json:"url"`
}

type googleSafeBrowsingResponse struct {
	Matches []googleSafeBrowsingMatch `json:"matches"`
}

type googleSafeBrowsingMatch struct {
	ThreatType string `json:"threatType"`
}

func newGoogleSafeBrowsingChecker(apiKey string, client *http.Client, endpoint string) (*googleSafeBrowsingChecker, error) {
	var err error
	apiKey, err = normalizeGoogleSafeBrowsingAPIKey(apiKey)
	if err != nil {
		return nil, err
	}
	if apiKey == "" {
		return nil, errors.New("Google Safe Browsing API key is required")
	}
	if err := validateURLSafetyEndpoint(endpoint); err != nil {
		return nil, fmt.Errorf("Google Safe Browsing endpoint: %w", err)
	}
	if client == nil {
		client = newURLSafetyHTTPClient()
	}
	return &googleSafeBrowsingChecker{apiKey: apiKey, client: client, endpoint: endpoint}, nil
}

func (c *googleSafeBrowsingChecker) Check(ctx context.Context, target string) (urlSafetyVerdict, error) {
	payload := googleSafeBrowsingRequest{
		Client: googleSafeBrowsingClient{ClientID: "shortlink", ClientVersion: "1.0"},
		ThreatInfo: googleSafeBrowsingThreatInfo{
			ThreatTypes: []string{
				"MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION",
			},
			PlatformTypes:    []string{"ANY_PLATFORM"},
			ThreatEntryTypes: []string{"URL"},
			ThreatEntries:    []googleSafeBrowsingThreatEntry{{URL: target}},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return urlSafetyVerdict{}, fmt.Errorf("Google Safe Browsing: encode request: %w", err)
	}
	endpoint, _ := url.Parse(c.endpoint)
	query := endpoint.Query()
	query.Set("key", c.apiKey)
	endpoint.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return urlSafetyVerdict{}, fmt.Errorf("Google Safe Browsing: create request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return urlSafetyVerdict{}, sanitizedURLSafetyRequestError("Google Safe Browsing", err)
	}
	defer response.Body.Close()
	responseBody, err := readURLSafetyResponse(response)
	if err != nil {
		return urlSafetyVerdict{}, fmt.Errorf("Google Safe Browsing: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return urlSafetyVerdict{}, fmt.Errorf("Google Safe Browsing: status %d", response.StatusCode)
	}
	var result googleSafeBrowsingResponse
	if err := json.Unmarshal(responseBody, &result); err != nil {
		return urlSafetyVerdict{}, fmt.Errorf("Google Safe Browsing: decode response: %w", err)
	}
	if len(result.Matches) == 0 {
		return urlSafetyVerdict{}, nil
	}
	threats := make([]string, 0, len(result.Matches))
	seen := make(map[string]bool, len(result.Matches))
	for _, match := range result.Matches {
		threat := strings.TrimSpace(match.ThreatType)
		if threat != "" && !seen[threat] {
			seen[threat] = true
			threats = append(threats, threat)
		}
	}
	return urlSafetyVerdict{Unsafe: true, Provider: "google_safe_browsing", Threats: threats}, nil
}

type urlHausChecker struct {
	authKey  string
	client   *http.Client
	endpoint string
}

type urlHausResponse struct {
	QueryStatus string   `json:"query_status"`
	Threat      string   `json:"threat"`
	URLStatus   string   `json:"url_status"`
	Tags        []string `json:"tags"`
}

func newURLHausChecker(authKey string, client *http.Client, endpoint string) (*urlHausChecker, error) {
	authKey, err := normalizeURLSafetySecret(authKey, "URLhaus Auth-Key")
	if err != nil {
		return nil, err
	}
	if authKey == "" {
		return nil, errors.New("URLhaus Auth-Key is required")
	}
	if err := validateURLSafetyEndpoint(endpoint); err != nil {
		return nil, fmt.Errorf("URLhaus endpoint: %w", err)
	}
	if client == nil {
		client = newURLSafetyHTTPClient()
	}
	return &urlHausChecker{authKey: authKey, client: client, endpoint: endpoint}, nil
}

func (c *urlHausChecker) Check(ctx context.Context, target string) (urlSafetyVerdict, error) {
	form := url.Values{"url": {target}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return urlSafetyVerdict{}, fmt.Errorf("URLhaus: create request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Auth-Key", c.authKey)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := c.client.Do(request)
	if err != nil {
		return urlSafetyVerdict{}, sanitizedURLSafetyRequestError("URLhaus", err)
	}
	defer response.Body.Close()
	responseBody, err := readURLSafetyResponse(response)
	if err != nil {
		return urlSafetyVerdict{}, fmt.Errorf("URLhaus: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return urlSafetyVerdict{}, fmt.Errorf("URLhaus: status %d", response.StatusCode)
	}
	var result urlHausResponse
	if err := json.Unmarshal(responseBody, &result); err != nil {
		return urlSafetyVerdict{}, fmt.Errorf("URLhaus: decode response: %w", err)
	}
	switch result.QueryStatus {
	case "no_results":
		return urlSafetyVerdict{}, nil
	case "ok":
		threats := make([]string, 0, 2+len(result.Tags))
		if result.Threat != "" {
			threats = append(threats, result.Threat)
		}
		if result.URLStatus != "" {
			threats = append(threats, "status:"+result.URLStatus)
		}
		threats = append(threats, result.Tags...)
		return urlSafetyVerdict{Unsafe: true, Provider: "urlhaus", Threats: threats}, nil
	default:
		return urlSafetyVerdict{}, fmt.Errorf("URLhaus: unexpected query status %q", result.QueryStatus)
	}
}

func validateURLSafetyEndpoint(endpoint string) error {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return errors.New("endpoint must be an absolute http(s) URL")
	}
	return nil
}

func sanitizedURLSafetyRequestError(provider string, err error) error {
	var requestError *url.Error
	if errors.As(err, &requestError) && requestError.Err != nil {
		err = requestError.Err
	}
	return fmt.Errorf("%s request failed: %w", provider, err)
}

func readURLSafetyResponse(response *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumURLSafetyResponse+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(body) > maximumURLSafetyResponse {
		return nil, errors.New("response is too large")
	}
	return body, nil
}

type urlSafetyPolicy struct {
	BlockPrivateHosts bool
	BlockedHosts      []string
}

func checkLocalURLSafety(target string, policy urlSafetyPolicy) (urlSafetyVerdict, error) {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Hostname() == "" {
		return urlSafetyVerdict{}, errors.New("parse target URL for safety check")
	}
	host := canonicalURLSafetyHost(parsed.Hostname())
	for _, blocked := range policy.BlockedHosts {
		if urlSafetyHostMatches(host, blocked) {
			return urlSafetyVerdict{
				Unsafe: true, Provider: "local_policy", Threats: []string{"blocked_host"},
			}, nil
		}
	}
	if policy.BlockPrivateHosts && isPrivateURLSafetyHost(host) {
		return urlSafetyVerdict{
			Unsafe: true, Provider: "local_policy", Threats: []string{"private_host"},
		}, nil
	}
	return urlSafetyVerdict{}, nil
}

func canonicalURLSafetyHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if address, err := netip.ParseAddr(host); err == nil {
		return canonicalURLSafetyAddress(address)
	}
	return host
}

func canonicalURLSafetyAddress(address netip.Addr) string {
	address = address.Unmap()
	if address.Is6() {
		address = address.WithZone("")
	}
	return address.String()
}

func urlSafetyHostMatches(host, blocked string) bool {
	blocked = canonicalURLSafetyHost(blocked)
	if host == blocked {
		return true
	}
	if _, err := netip.ParseAddr(blocked); err == nil {
		return false
	}
	return strings.HasSuffix(host, "."+blocked)
}

var nonPublicTargetPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
}

func isPrivateURLSafetyHost(host string) bool {
	address, addressErr := netip.ParseAddr(host)
	if addressErr == nil {
		address = address.Unmap()
		if address.Is6() {
			address = address.WithZone("")
		}
		if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() ||
			address.IsLinkLocalMulticast() || address.IsUnspecified() || address.IsMulticast() ||
			!address.IsGlobalUnicast() {
			return true
		}
		for _, prefix := range nonPublicTargetPrefixes {
			if prefix.Contains(address) {
				return true
			}
		}
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".home.arpa") || !strings.Contains(host, ".") ||
		looksLikeObfuscatedIPv4Host(host) {
		return true
	}
	return false
}

func looksLikeObfuscatedIPv4Host(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		if strings.HasPrefix(part, "0x") {
			if len(part) == 2 {
				return false
			}
			for _, character := range part[2:] {
				if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
					return false
				}
			}
			continue
		}
		for _, character := range part {
			if character < '0' || character > '9' {
				return false
			}
		}
	}
	return true
}

func (s *server) allowSafeTarget(w http.ResponseWriter, r *http.Request, target string) bool {
	settings, checker := s.urlSafetyRuntime()
	if !settings.URLSafetyEnabled {
		return true
	}
	verdict, err := checkLocalURLSafety(target, urlSafetyPolicy{
		BlockPrivateHosts: settings.URLSafetyBlockPrivateHosts,
		BlockedHosts:      settings.URLSafetyBlockedHosts,
	})
	if err == nil && !verdict.Unsafe && checker != nil {
		verdict, err = checker.Check(r.Context(), target)
	}
	host := ""
	if parsed, parseErr := url.Parse(target); parseErr == nil {
		host = parsed.Hostname()
	}
	if verdict.Unsafe {
		if s.logger != nil {
			s.logger.Warn("unsafe target URL blocked", "host", host, "provider", verdict.Provider, "threats", verdict.Threats)
		}
		writeAPIError(w, http.StatusUnprocessableEntity, "unsafe_url", "目标地址未通过恶意链接检查")
		return false
	}
	if err == nil {
		return true
	}
	if s.logger != nil {
		s.logger.Error("target URL safety check failed", "host", host, "error", err, "fail_closed", settings.URLSafetyFailClosed)
	}
	if !settings.URLSafetyFailClosed {
		return true
	}
	w.Header().Set("Retry-After", "30")
	writeAPIError(w, http.StatusServiceUnavailable, "url_safety_unavailable", "恶意链接检查服务暂时不可用，请稍后重试")
	return false
}
