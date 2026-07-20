package app

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"shortlink/web"
)

const assetVersion = "20260720-6"

type server struct {
	cfg       Config
	store     *Store
	auth      *sessionManager
	challenge challengeVerifier
	limiter   *rateLimiter
	clientIPs *clientIPResolver
	purger    cachePurger
	logger    *slog.Logger
	templates *template.Template

	settingsMu sync.RWMutex
	settings   runtimeSettings
	urlSafety  urlSafetyChecker
	primaryMu  sync.RWMutex
	primary    *Domain
}

type principal struct {
	User  User
	Actor Actor
}

type principalContextKey struct{}

func NewHandler(cfg Config, store *Store, logger *slog.Logger) (http.Handler, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, errors.New("store is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if err := bootstrapStore(cfg, store); err != nil {
		return nil, err
	}
	templates, err := template.ParseFS(web.Files, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	challenge, err := newChallengeVerifier(cfg, store)
	if err != nil {
		return nil, fmt.Errorf("initialize Turnstile: %w", err)
	}
	settings, err := readRuntimeSettings(context.Background(), store)
	if err != nil {
		return nil, fmt.Errorf("load application settings: %w", err)
	}
	urlSafety, err := newURLSafetyChecker(settings)
	if err != nil {
		return nil, fmt.Errorf("initialize URL safety checks: %w", err)
	}

	s := &server{
		cfg:       cfg,
		store:     store,
		auth:      newSessionManager(cfg),
		challenge: challenge,
		urlSafety: urlSafety,
		limiter:   newRateLimiter(),
		clientIPs: newClientIPResolver(cfg.TrustedProxyCIDRs),
		purger:    newCachePurger(cfg),
		logger:    logger,
		templates: templates,
		settings:  settings,
	}
	if err := s.refreshPrimaryDomain(context.Background()); err != nil {
		return nil, fmt.Errorf("load primary domain: %w", err)
	}

	mux := http.NewServeMux()
	staticFiles, err := fs.Sub(web.Files, "static")
	if err != nil {
		return nil, fmt.Errorf("open static files: %w", err)
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", s.staticHandler(http.FileServer(http.FS(staticFiles)))))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /register", s.registerPage)
	mux.HandleFunc("POST /register", s.register)
	mux.Handle("POST /logout", s.requirePageAuth(http.HandlerFunc(s.logout)))
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /favicon.ico", s.favicon)
	mux.Handle("GET /{$}", s.requirePageAuth(http.HandlerFunc(s.dashboard)))

	mux.Handle("GET /api/links", s.requireAPIAuth(http.HandlerFunc(s.listLinks)))
	mux.Handle("POST /api/links", s.requireAPIAuth(http.HandlerFunc(s.createLink)))
	mux.Handle("GET /api/links/{code}", s.requireAPIAuth(http.HandlerFunc(s.getLink)))
	mux.Handle("PUT /api/links/{code}", s.requireAPIAuth(http.HandlerFunc(s.updateLink)))
	mux.Handle("DELETE /api/links/{code}", s.requireAPIAuth(http.HandlerFunc(s.deleteLink)))
	mux.Handle("GET /api/links/{code}/qr.png", s.requireAPIAuth(http.HandlerFunc(s.linkQR)))
	mux.Handle("GET /api/domains", s.requireAPIAuth(http.HandlerFunc(s.listAvailableDomains)))

	mux.Handle("GET /api/admin/domains", s.requirePermission(PermissionDomainsManage, http.HandlerFunc(s.listAdminDomains)))
	mux.Handle("POST /api/admin/domains", s.requirePermission(PermissionDomainsManage, http.HandlerFunc(s.createDomain)))
	mux.Handle("GET /api/admin/domains/{id}", s.requirePermission(PermissionDomainsManage, http.HandlerFunc(s.getDomain)))
	mux.Handle("PUT /api/admin/domains/{id}", s.requirePermission(PermissionDomainsManage, http.HandlerFunc(s.updateDomain)))
	mux.Handle("DELETE /api/admin/domains/{id}", s.requirePermission(PermissionDomainsManage, http.HandlerFunc(s.deleteDomain)))
	mux.Handle("GET /api/admin/settings", s.requirePermission(PermissionSettingsManage, http.HandlerFunc(s.getSettings)))
	mux.Handle("PUT /api/admin/settings", s.requirePermission(PermissionSettingsManage, http.HandlerFunc(s.updateSettings)))

	mux.HandleFunc("GET /{code}", s.redirect)

	// Normalize trusted internal proxy requests before rate limiting and normal
	// routing. This makes proxied static assets follow the same route as a
	// direct request to the original custom domain.
	handler := s.recoverMiddleware(s.securityHeaders(s.logRequests(s.proxyRoute(s.globalRateLimit(s.primaryDomainRouter(mux))))))
	return handler, nil
}

func bootstrapStore(cfg Config, store *Store) error {
	usernameKey, err := normalizeUsername(cfg.AdminUsername)
	if err != nil {
		return fmt.Errorf("ADMIN_USERNAME: %w", err)
	}
	passwordHash := "already-bootstrapped"
	current, getErr := store.GetUser(context.Background(), bootstrapAdminID)
	if getErr != nil && !errors.Is(getErr, ErrNotFound) {
		return fmt.Errorf("read bootstrap administrator: %w", getErr)
	}
	if errors.Is(getErr, ErrNotFound) || current.UsernameKey == bootstrapAdminKey || current.PasswordHash == "" {
		passwordHash, err = hashPassword(cfg.AdminPassword)
		if err != nil {
			return fmt.Errorf("ADMIN_PASSWORD: %w", err)
		}
	} else {
		passwordHash = current.PasswordHash
	}

	legacyURL := cfg.LegacyPublicBaseURL
	if legacyURL == "" {
		legacyURL = cfg.PublicBaseURL
	}
	baseURL, hostKey, err := normalizeLegacyBaseURL(legacyURL)
	if err != nil {
		return err
	}
	_, _, err = store.Bootstrap(context.Background(), BootstrapInput{
		Username:     strings.TrimSpace(cfg.AdminUsername),
		UsernameKey:  usernameKey,
		PasswordHash: passwordHash,
		BaseURL:      baseURL,
		HostKey:      hostKey,
	})
	if err != nil {
		return fmt.Errorf("bootstrap administrator: %w", err)
	}
	return nil
}

func normalizeLegacyBaseURL(raw string) (string, string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", "", nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "", "", errors.New("PUBLIC_BASE_URL is invalid")
	}
	host, err := normalizeHost(parsed.Host)
	if err != nil {
		return "", "", errors.New("PUBLIC_BASE_URL has an invalid host")
	}
	return raw, host, nil
}

func (s *server) principal(r *http.Request) (principal, error) {
	claims, err := s.auth.claims(r)
	if err != nil {
		return principal{}, errInvalidSession
	}
	user, err := s.store.GetUser(r.Context(), claims.UserID)
	if err != nil || !user.Enabled || user.SessionVersion != claims.SessionVersion {
		return principal{}, errInvalidSession
	}
	return principal{User: user, Actor: user.Actor()}, nil
}

func principalFromContext(ctx context.Context) (principal, bool) {
	value, ok := ctx.Value(principalContextKey{}).(principal)
	return value, ok
}

func (s *server) requirePageAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, err := s.principal(r)
		if err != nil {
			s.noStore(w)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalContextKey{}, identity)))
	})
}

func (s *server) requireAPIAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.noStore(w)
		identity, err := s.principal(r)
		if err != nil {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "请先登录")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalContextKey{}, identity)))
	})
}

func (s *server) requirePermission(permission string, next http.Handler) http.Handler {
	return s.requireAPIAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, _ := principalFromContext(r.Context())
		if !identity.Actor.HasPermission(permission) {
			writeAPIError(w, http.StatusForbidden, "forbidden", "没有执行此操作的权限")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func (s *server) render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.templates.ExecuteTemplate(w, name, data); err != nil {
		s.logger.Error("render template", "name", name, "error", err)
	}
}

func (s *server) health(w http.ResponseWriter, _ *http.Request) {
	s.noStore(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) favicon(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/static/favicon.svg?v="+assetVersion, http.StatusTemporaryRedirect)
}

func (s *server) staticHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Cloudflare-CDN-Cache-Control", "public, max-age=86400")
		next.ServeHTTP(w, r)
	})
}

func (s *server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self' https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

func (s *server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				s.logger.Error("panic", "error", recovered, "stack", string(debug.Stack()))
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(recorder, r)
		host := r.Host
		path := r.URL.Path
		if proxy, ok := r.Context().Value(proxyRouteContextKey{}).(proxyRouteContext); ok {
			host = proxy.IngressHost
			path = proxy.IngressPath
			s.logger.Info("http request", "method", r.Method, "host", host,
				"routing_host", s.routingHost(r), "path", path, "routing_path", r.URL.Path,
				"status", recorder.status, "duration_ms", time.Since(started).Milliseconds())
			return
		}
		s.logger.Info("http request", "method", r.Method, "host", host,
			"routing_host", s.routingHost(r), "path", path, "status", recorder.status,
			"duration_ms", time.Since(started).Milliseconds())
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.wroteHeader {
		return
	}
	r.wroteHeader = true
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(body []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	return r.ResponseWriter.Write(body)
}
