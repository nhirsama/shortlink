package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"shortlink/web"
)

type server struct {
	cfg       Config
	baseURL   string
	store     *Store
	auth      *sessionManager
	purger    cachePurger
	logger    *slog.Logger
	templates *template.Template
}

type linkResponse struct {
	Link
	ShortURL string `json:"short_url"`
	QRURL    string `json:"qr_url"`
}

type listResponse struct {
	Items []linkResponse `json:"items"`
	Total int            `json:"total"`
	Page  int            `json:"page"`
}

type linkInput struct {
	TargetURL string `json:"target_url"`
	Enabled   *bool  `json:"enabled,omitempty"`
}

func NewHandler(cfg Config, store *Store, logger *slog.Logger) (http.Handler, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	templates, err := template.ParseFS(web.Files, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	s := &server{
		cfg:       cfg,
		baseURL:   strings.TrimRight(cfg.PublicBaseURL, "/"),
		store:     store,
		auth:      newSessionManager(cfg),
		purger:    newCachePurger(cfg),
		logger:    logger,
		templates: templates,
	}

	mux := http.NewServeMux()
	staticFiles, err := fs.Sub(web.Files, "static")
	if err != nil {
		return nil, fmt.Errorf("open static files: %w", err)
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", s.staticHandler(http.FileServer(http.FS(staticFiles)))))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /favicon.ico", s.favicon)
	mux.Handle("GET /{$}", s.requirePageAuth(http.HandlerFunc(s.dashboard)))

	mux.Handle("GET /api/links", s.requireAPIAuth(http.HandlerFunc(s.listLinks)))
	mux.Handle("POST /api/links", s.requireAPIAuth(http.HandlerFunc(s.createLink)))
	mux.Handle("GET /api/links/{code}", s.requireAPIAuth(http.HandlerFunc(s.getLink)))
	mux.Handle("PUT /api/links/{code}", s.requireAPIAuth(http.HandlerFunc(s.updateLink)))
	mux.Handle("DELETE /api/links/{code}", s.requireAPIAuth(http.HandlerFunc(s.deleteLink)))
	mux.Handle("GET /api/links/{code}/qr.png", s.requireAPIAuth(http.HandlerFunc(s.linkQR)))

	mux.HandleFunc("GET /{code}", s.redirect)

	return s.recoverMiddleware(s.securityHeaders(s.logRequests(mux))), nil
}

func (s *server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	if s.auth.authenticated(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "login.html", map[string]any{"Error": ""})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	if err := r.ParseForm(); err != nil {
		s.render(w, http.StatusBadRequest, "login.html", map[string]any{"Error": "登录请求无效"})
		return
	}
	if !s.auth.credentialsMatch(r.FormValue("username"), r.FormValue("password")) {
		s.render(w, http.StatusUnauthorized, "login.html", map[string]any{"Error": "账号或密码错误"})
		return
	}
	if err := s.auth.issue(w); err != nil {
		s.logger.Error("issue session", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	s.auth.clear(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *server) dashboard(w http.ResponseWriter, _ *http.Request) {
	s.noStore(w)
	s.render(w, http.StatusOK, "index.html", map[string]any{
		"BaseURL":  s.cfg.PublicBaseURL,
		"Username": s.cfg.AdminUsername,
	})
}

func (s *server) listLinks(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	page := clampInt(queryInt(r, "page", 1), 1, 1_000_000)
	pageSize := clampInt(queryInt(r, "page_size", 100), 1, 200)
	links, total, err := s.store.ListLinks(r.Context(), pageSize, (page-1)*pageSize)
	if err != nil {
		s.internalAPIError(w, "list links", err)
		return
	}
	items := make([]linkResponse, len(links))
	for i, link := range links {
		items[i] = s.toResponse(link)
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: total, Page: page})
}

func (s *server) createLink(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	var input linkInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	target, err := validateTargetURL(input.TargetURL)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_url", err.Error())
		return
	}
	link, err := s.store.CreateLink(r.Context(), target, s.cfg.ShortCodeSecret)
	if err != nil {
		s.internalAPIError(w, "create link", err)
		return
	}
	s.purge(r, link.Code)
	writeJSON(w, http.StatusCreated, s.toResponse(link))
}

func (s *server) getLink(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	link, err := s.store.GetLink(r.Context(), r.PathValue("code"))
	if err != nil {
		s.handleStoreAPIError(w, "get link", err)
		return
	}
	writeJSON(w, http.StatusOK, s.toResponse(link))
}

func (s *server) updateLink(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	code := r.PathValue("code")
	current, err := s.store.GetLink(r.Context(), code)
	if err != nil {
		s.handleStoreAPIError(w, "get link for update", err)
		return
	}
	var input linkInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	target := current.TargetURL
	if input.TargetURL != "" {
		target, err = validateTargetURL(input.TargetURL)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_url", err.Error())
			return
		}
	}
	enabled := current.Enabled
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	updated, err := s.store.UpdateLink(r.Context(), code, target, enabled)
	if err != nil {
		s.handleStoreAPIError(w, "update link", err)
		return
	}
	s.purge(r, code)
	writeJSON(w, http.StatusOK, s.toResponse(updated))
}

func (s *server) deleteLink(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	code := r.PathValue("code")
	if err := s.store.DeleteLink(r.Context(), code); err != nil {
		s.handleStoreAPIError(w, "delete link", err)
		return
	}
	s.purge(r, code)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) linkQR(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	code := r.PathValue("code")
	if _, err := s.store.GetLink(r.Context(), code); err != nil {
		s.handleStoreAPIError(w, "get link for qr", err)
		return
	}
	png, err := encodeStyledQR(s.shortURL(code))
	if err != nil {
		s.internalAPIError(w, "encode qr code", err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Disposition", `inline; filename="`+code+`.png"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(png)
}

func (s *server) redirect(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	if !validShortCode(code) {
		s.noStore(w)
		http.NotFound(w, r)
		return
	}
	targetURL, enabled, err := s.store.ResolveLink(r.Context(), code)
	if errors.Is(err, ErrNotFound) {
		s.noStore(w)
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.noStore(w)
		s.logger.Error("resolve short link", "code", code, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !enabled {
		s.noStore(w)
		http.Error(w, "link disabled", http.StatusGone)
		return
	}

	s.redirectCacheHeaders(w, code)
	w.Header().Set("Location", targetURL)
	w.WriteHeader(http.StatusFound)
}

func (s *server) health(w http.ResponseWriter, _ *http.Request) {
	s.noStore(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) favicon(w http.ResponseWriter, _ *http.Request) {
	s.noStore(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) requirePageAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.auth.authenticated(r) {
			s.noStore(w)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) requireAPIAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.noStore(w)
		if !s.auth.authenticated(r) {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "请先登录")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.templates.ExecuteTemplate(w, name, data); err != nil {
		s.logger.Error("render template", "name", name, "error", err)
	}
}

func (s *server) toResponse(link Link) linkResponse {
	return linkResponse{
		Link:     link,
		ShortURL: s.shortURL(link.Code),
		QRURL:    "/api/links/" + url.PathEscape(link.Code) + "/qr.png",
	}
}

func (s *server) shortURL(code string) string {
	return s.baseURL + "/" + code
}

func (s *server) purge(r *http.Request, code string) {
	if err := s.purger.Purge(r.Context(), s.shortURL(code)); err != nil {
		s.logger.Warn("purge edge cache", "code", code, "error", err)
	}
}

func (s *server) redirectCacheHeaders(w http.ResponseWriter, code string) {
	// Browsers revalidate every visit; Cloudflare may serve the redirect from its edge.
	w.Header().Set("Cache-Control", "no-cache")
	if s.cfg.CloudflareEdgeTTL > 0 {
		ttl := int(s.cfg.CloudflareEdgeTTL.Seconds())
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

func (s *server) noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Cloudflare-CDN-Cache-Control", "no-store")
	w.Header().Set("CDN-Cache-Control", "no-store")
}

func (s *server) staticHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Cloudflare-CDN-Cache-Control", "public, max-age=86400")
		next.ServeHTTP(w, r)
	})
}

func (s *server) handleStoreAPIError(w http.ResponseWriter, operation string, err error) {
	if errors.Is(err, ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "not_found", "短链接不存在")
		return
	}
	s.internalAPIError(w, operation, err)
}

func (s *server) internalAPIError(w http.ResponseWriter, operation string, err error) {
	s.logger.Error(operation, "error", err)
	writeAPIError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
}

func (s *server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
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
		s.logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", recorder.status,
			"duration_ms", time.Since(started).Milliseconds(),
		)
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

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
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
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func validateTargetURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", errors.New("目标地址必须是完整的 http 或 https URL")
	}
	if parsed.User != nil {
		return "", errors.New("目标地址不能包含用户名或密码")
	}
	return parsed.String(), nil
}

func validShortCode(code string) bool {
	if len(code) != shortCodeLength {
		return false
	}
	for i := range len(code) {
		char := code[i]
		if !((char >= '0' && char <= '9') ||
			(char >= 'A' && char <= 'Z') ||
			(char >= 'a' && char <= 'z')) {
			return false
		}
	}
	return true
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
