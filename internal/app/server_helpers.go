package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const proxyRoutePrefix = "/_shortlink_proxy/"

type routingHostContextKey struct{}

type proxyRouteContextKey struct{}

type proxyRouteContext struct {
	IngressHost string
	IngressPath string
}

func (s *server) globalRateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/static/") || r.URL.Path == "/healthz" || r.URL.Path == "/favicon.ico" {
			next.ServeHTTP(w, r)
			return
		}
		settings := s.runtimeSettings()
		if !s.allowRate(w, r, "global", settings.GlobalRatePerMinute, rateLimitBurst(settings.GlobalRatePerMinute)) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) refreshPrimaryDomain(ctx context.Context) error {
	domain, err := s.store.GetPrimaryDomain(ctx)
	s.primaryMu.Lock()
	defer s.primaryMu.Unlock()
	if errors.Is(err, ErrNotFound) {
		s.primary = nil
		return nil
	}
	if err != nil {
		return err
	}
	s.primary = &domain
	return nil
}

func (s *server) refreshPrimaryDomainAfterMutation(operation string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.refreshPrimaryDomain(ctx); err != nil {
		s.logger.Error("refresh primary domain", "operation", operation, "error", err)
	}
}

func (s *server) currentPrimaryDomain() (Domain, bool) {
	s.primaryMu.RLock()
	defer s.primaryMu.RUnlock()
	if s.primary == nil {
		return Domain{}, false
	}
	return *s.primary, true
}

func (s *server) routingHost(r *http.Request) string {
	if host, ok := r.Context().Value(routingHostContextKey{}).(string); ok && host != "" {
		return host
	}
	return r.Host
}

func splitProxyRoutePath(path string) (host, originalPath string, matched bool, err error) {
	if !strings.HasPrefix(path, proxyRoutePrefix) {
		return "", "", false, nil
	}
	remainder := strings.TrimPrefix(path, proxyRoutePrefix)
	separator := strings.IndexByte(remainder, '/')
	if separator <= 0 {
		return "", "", true, ErrInvalidDomain
	}
	host, err = normalizeHost(remainder[:separator])
	if err != nil {
		return "", "", true, err
	}
	originalPath = remainder[separator:]
	if originalPath == "" {
		originalPath = "/"
	}
	return canonicalHostKey(host), originalPath, true, nil
}

func (s *server) proxyRouteAllowed(r *http.Request) (bool, string) {
	allowed := s.runtimeSettings().ProxyRouteAllowedCIDRs
	if len(allowed) == 0 {
		return false, "allowlist_empty"
	}
	contains := func(raw string) bool {
		address, err := parseRequestAddress(raw)
		if err != nil {
			return false
		}
		for _, prefix := range allowed {
			if prefix.Contains(address) {
				return true
			}
		}
		return false
	}

	peer, err := parseRequestAddress(r.RemoteAddr)
	if err != nil {
		return false, "invalid_peer_address"
	}
	if contains(peer.String()) {
		return true, "direct_peer"
	}
	if s.clientIPs == nil || !s.clientIPs.isTrustedProxy(peer) {
		return false, "untrusted_forwarding_peer"
	}

	connectingValues := r.Header.Values("CF-Connecting-IP")
	if len(connectingValues) == 1 && contains(connectingValues[0]) {
		return true, "cf_connecting_ip"
	}
	forwarded, valid := parseForwardedFor(r.Header.Values("X-Forwarded-For"))
	if !valid {
		return false, "invalid_x_forwarded_for"
	}
	if len(forwarded) > 0 && contains(forwarded[len(forwarded)-1].String()) {
		return true, "x_forwarded_for"
	}
	return false, "forwarded_source_not_allowed"
}

func (s *server) proxyRoute(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, originalPath, matched, err := splitProxyRoutePath(r.URL.Path)
		if !matched {
			next.ServeHTTP(w, r)
			return
		}
		allowed, denialReason := s.proxyRouteAllowed(r)
		if err != nil || !allowed {
			if err != nil {
				denialReason = "invalid_proxy_path"
			}
			s.logger.Warn("proxy route denied",
				"reason", denialReason,
				"remote_addr", r.RemoteAddr,
				"cf_connecting_ip", r.Header.Get("CF-Connecting-IP"),
				"x_forwarded_for", r.Header.Get("X-Forwarded-For"),
				"path", r.URL.Path,
			)
			s.publicNotFound(w)
			return
		}

		ctx := context.WithValue(r.Context(), routingHostContextKey{}, host)
		ctx = context.WithValue(ctx, proxyRouteContextKey{}, proxyRouteContext{
			IngressHost: r.Host,
			IngressPath: r.URL.Path,
		})
		proxied := r.Clone(ctx)
		// The rest of the application routes by r.Host. Keep the original
		// hostname there instead of requiring each handler to know about the
		// internal cache path.
		proxied.Host = host
		requestURL := *r.URL
		requestURL.Path = originalPath
		requestURL.RawPath = ""
		if requestURL.Host != "" {
			requestURL.Host = host
		}
		proxied.URL = &requestURL
		proxied.RequestURI = originalPath
		if requestURL.RawQuery != "" {
			proxied.RequestURI += "?" + requestURL.RawQuery
		}
		*r = *proxied
		next.ServeHTTP(w, r)
	})
}

func (s *server) primaryDomainRouter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primary, configured := s.currentPrimaryDomain()
		if !configured || canonicalHostKey(s.routingHost(r)) == canonicalHostKey(primary.HostKey) {
			next.ServeHTTP(w, r)
			return
		}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			(strings.HasPrefix(r.URL.Path, "/static/") || r.URL.Path == "/favicon.ico") {
			next.ServeHTTP(w, r)
			return
		}
		code := strings.TrimPrefix(r.URL.Path, "/")
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !strings.Contains(code, "/") && validShortCode(code) {
			// Route secondary-domain short codes directly. Passing the request back
			// through the main mux would let a primary-only route such as /register
			// win because it also happens to match the eight-character code format.
			r.SetPathValue("code", code)
			s.redirect(w, r)
			return
		}
		s.publicNotFound(w)
	})
}

func (s *server) publicNotFound(w http.ResponseWriter) {
	s.noStore(w)
	primary, configured := s.currentPrimaryDomain()
	data := map[string]any{"AssetVersion": assetVersion}
	if configured {
		data["PrimaryURL"] = primary.BaseURL
		data["PrimaryHost"] = primary.HostKey
	}
	s.render(w, http.StatusNotFound, "not_found.html", data)
}

func (s *server) allowRate(w http.ResponseWriter, r *http.Request, scope string, perMinute, burst int) bool {
	key := "unknown"
	if address, err := s.clientIPs.ClientIP(r); err == nil {
		key = address.String()
	} else if host, _, splitErr := strings.Cut(r.RemoteAddr, ":"); splitErr {
		key = host
	} else if r.RemoteAddr != "" {
		key = r.RemoteAddr
	}
	decision, err := s.limiter.Allow(scope, key, perMinute, burst)
	if err != nil {
		s.logger.Error("rate limiter", "error", err, "scope", scope)
		writeRateLimitError(w, r)
		return false
	}
	if decision.Allowed {
		return true
	}
	if retry := decision.RetryAfterSeconds(); retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
	}
	writeRateLimitError(w, r)
	return false
}

func (s *server) allowRateWindow(w http.ResponseWriter, r *http.Request, scope string, limit, burst int, window time.Duration) bool {
	key := "unknown"
	if address, err := s.clientIPs.ClientIP(r); err == nil {
		key = address.String()
	} else if r.RemoteAddr != "" {
		key = r.RemoteAddr
	}
	decision, err := s.limiter.AllowWindow(scope, key, limit, burst, window)
	if err != nil {
		s.logger.Error("rate limiter", "error", err, "scope", scope)
		writeRateLimitError(w, r)
		return false
	}
	if decision.Allowed {
		return true
	}
	if retry := decision.RetryAfterSeconds(); retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
	}
	writeRateLimitError(w, r)
	return false
}

func (s *server) allowRateForUser(w http.ResponseWriter, r *http.Request, scope string, perMinute, burst int, userID int64) bool {
	if userID <= 0 {
		return true
	}
	decision, err := s.limiter.Allow(scope, fmt.Sprintf("user:%d", userID), perMinute, burst)
	if err != nil {
		s.logger.Error("rate limiter", "error", err, "scope", scope)
		writeRateLimitError(w, r)
		return false
	}
	if decision.Allowed {
		return true
	}
	if retry := decision.RetryAfterSeconds(); retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
	}
	writeRateLimitError(w, r)
	return false
}

// rateLimitBurst bounds the immediate burst while preserving the configured
// refill rate for unusually high limits.
func rateLimitBurst(limit int) int {
	if limit <= 0 {
		return 0
	}
	return min(limit, maximumRateLimitBurst)
}

func writeRateLimitError(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeAPIError(w, http.StatusTooManyRequests, "rate_limited", "请求过于频繁，请稍后重试")
		return
	}
	http.Error(w, "请求过于频繁，请稍后重试", http.StatusTooManyRequests)
}

func clientAddress(s *server, r *http.Request) string {
	if address, err := s.clientIPs.ClientIP(r); err == nil {
		return address.String()
	}
	return ""
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	contentType := strings.TrimSpace(r.Header.Get("Content-Type"))
	if contentType == "" {
		return errors.New("请求必须使用 application/json")
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "application/json" {
		return errors.New("请求必须使用 application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("请求内容不是有效 JSON: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("请求只能包含一个 JSON 对象")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}

func (s *server) noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Cloudflare-CDN-Cache-Control", "no-store")
	w.Header().Set("CDN-Cache-Control", "no-store")
}

func (s *server) redirectCacheHeaders(w http.ResponseWriter, code string, expiresAt *time.Time) {
	w.Header().Set("Cache-Control", "no-cache")
	ttl := int(s.edgeTTL().Seconds())
	if expiresAt != nil {
		remaining := int(time.Until(*expiresAt).Seconds())
		if remaining < ttl {
			ttl = remaining
		}
	}
	if ttl > 0 {
		value := fmt.Sprintf("public, max-age=%d, stale-while-revalidate=30", ttl)
		w.Header().Set("Cloudflare-CDN-Cache-Control", value)
		w.Header().Set("CDN-Cache-Control", value)
	} else {
		w.Header().Set("Cloudflare-CDN-Cache-Control", "no-store")
		w.Header().Set("CDN-Cache-Control", "no-store")
	}
	w.Header().Set("Cache-Tag", "shortlink-"+code)
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
}

func (s *server) purge(r *http.Request, zoneID string, urls ...string) {
	if err := s.purger.Purge(r.Context(), zoneID, urls...); err != nil {
		s.logger.Warn("purge edge cache", "error", err)
	}
}

func (s *server) purgeLinks(r *http.Request, links ...Link) {
	urlsByZone := make(map[string]map[string]bool)
	add := func(zoneID, linkURL string) {
		if linkURL == "" {
			return
		}
		if urlsByZone[zoneID] == nil {
			urlsByZone[zoneID] = make(map[string]bool)
		}
		urlsByZone[zoneID][linkURL] = true
	}
	for _, link := range links {
		add(link.DomainCloudflareZoneID, s.shortURL(link))
		zoneID, cacheURL := s.proxyCacheURL(link)
		add(zoneID, cacheURL)
	}
	for zoneID, urlSet := range urlsByZone {
		urls := make([]string, 0, len(urlSet))
		for linkURL := range urlSet {
			urls = append(urls, linkURL)
		}
		s.purge(r, zoneID, urls...)
	}
}

func (s *server) handleStoreAPIError(w http.ResponseWriter, operation string, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "资源不存在")
	case errors.Is(err, ErrForbidden):
		writeAPIError(w, http.StatusForbidden, "forbidden", "没有执行此操作的权限")
	case errors.Is(err, ErrDomainUnavailable):
		writeAPIError(w, http.StatusConflict, "domain_unavailable", "域名不可用，请选择其他域名")
	case errors.Is(err, ErrLinkExpired):
		writeAPIError(w, http.StatusGone, "link_expired", "短链接已过期")
	case errors.Is(err, ErrInvalidInput):
		writeAPIError(w, http.StatusBadRequest, "invalid_input", "请求参数无效")
	default:
		s.internalAPIError(w, operation, err)
	}
}

func (s *server) internalAPIError(w http.ResponseWriter, operation string, err error) {
	s.logger.Error(operation, "error", err)
	writeAPIError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
}

func (s *server) writeValidationError(w http.ResponseWriter, code, message string) {
	writeAPIError(w, http.StatusBadRequest, code, message)
}

func queryInt(r *http.Request, key string, fallback int) int {
	value, err := strconv.Atoi(r.URL.Query().Get(key))
	if err != nil {
		return fallback
	}
	return value
}

func clampInt(value, minimum, maximum int) int {
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}

func parsePathID(r *http.Request, name string) (int64, error) {
	value, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || value <= 0 {
		return 0, ErrNotFound
	}
	return value, nil
}

func validShortCode(code string) bool {
	if len(code) != shortCodeLength {
		return false
	}
	for i := range len(code) {
		char := code[i]
		if !((char >= '0' && char <= '9') || (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z')) {
			return false
		}
	}
	return true
}

func validateTargetURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > 8192 {
		return "", errors.New("目标地址长度必须在 1 到 8192 个字符之间")
	}
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", errors.New("目标地址必须是完整的 http 或 https URL")
	}
	if parsed.User != nil {
		return "", errors.New("目标地址不能包含用户名或密码")
	}
	return parsed.String(), nil
}

func (s *server) shortURL(link Link) string {
	if link.DomainBaseURL == "" || link.Code == "" {
		return ""
	}
	return strings.TrimRight(link.DomainBaseURL, "/") + "/" + link.Code
}

func proxyRoutePath(host, originalPath string) string {
	if !strings.HasPrefix(originalPath, "/") {
		originalPath = "/" + originalPath
	}
	return proxyRoutePrefix + canonicalHostKey(host) + originalPath
}

func (s *server) proxyCacheURL(link Link) (zoneID, cacheURL string) {
	primary, configured := s.currentPrimaryDomain()
	if !configured || primary.CloudflareZoneID == "" || link.DomainHostKey == "" || link.Code == "" ||
		canonicalHostKey(link.DomainHostKey) == canonicalHostKey(primary.HostKey) {
		return "", ""
	}
	return primary.CloudflareZoneID, strings.TrimRight(primary.BaseURL, "/") +
		proxyRoutePath(link.DomainHostKey, "/"+link.Code)
}

type linkResponse struct {
	Link
	ShortURL  string `json:"short_url"`
	QRURL     string `json:"qr_url"`
	IsExpired bool   `json:"is_expired"`
}

func (s *server) toResponse(link Link) linkResponse {
	return linkResponse{
		Link:      link,
		ShortURL:  s.shortURL(link),
		QRURL:     "/api/links/" + url.PathEscape(link.Code) + "/qr.png",
		IsExpired: link.Expired,
	}
}

func (s *server) redirect(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	if !validShortCode(code) {
		s.publicNotFound(w)
		return
	}
	link, err := s.store.GetLinkByHost(r.Context(), s.routingHost(r), code)
	switch {
	case errors.Is(err, ErrNotFound):
		s.publicNotFound(w)
		return
	case errors.Is(err, ErrDomainUnavailable):
		s.noStore(w)
		http.Error(w, "domain unavailable", http.StatusGone)
		return
	case errors.Is(err, ErrLinkExpired):
		s.noStore(w)
		http.Error(w, "link expired", http.StatusGone)
		return
	case err != nil:
		s.noStore(w)
		s.logger.Error("resolve short link", "code", code, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !link.Enabled {
		s.noStore(w)
		http.Error(w, "link disabled", http.StatusGone)
		return
	}
	s.redirectCacheHeaders(w, code, link.ExpiresAt)
	w.Header().Set("Location", link.TargetURL)
	w.WriteHeader(http.StatusFound)
}
