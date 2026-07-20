package app

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

type authFormValues struct {
	Username string
}

type dashboardPermissionData struct {
	MaxExpirationDays int
}

func (s *server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	if _, err := s.principal(r); err == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "login.html", map[string]any{
		"Error": "", "Registered": r.URL.Query().Get("registered") == "1", "RegistrationEnabled": s.runtimeSettings().RegistrationEnabled, "AssetVersion": assetVersion,
	})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	settings := s.runtimeSettings()
	if !s.allowRate(w, r, "login", settings.LoginRatePerMinute, rateLimitBurst(settings.LoginRatePerMinute)) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		s.render(w, http.StatusBadRequest, "login.html", map[string]any{"Error": "登录请求无效", "RegistrationEnabled": settings.RegistrationEnabled, "AssetVersion": assetVersion})
		return
	}
	usernameRaw := strings.TrimSpace(r.FormValue("username"))
	usernameKey, normalizeErr := normalizeUsername(usernameRaw)
	password := r.FormValue("password")
	user, userErr := s.store.GetUserByUsernameKey(r.Context(), usernameKey)
	if userErr != nil && !errors.Is(userErr, ErrNotFound) {
		s.logger.Error("read login user", "error", userErr)
		s.render(w, http.StatusInternalServerError, "login.html", map[string]any{"Error": "登录暂时不可用，请稍后重试", "RegistrationEnabled": settings.RegistrationEnabled, "AssetVersion": assetVersion})
		return
	}
	valid := false
	if userErr == nil && user.Enabled {
		valid, _ = verifyPassword(user.PasswordHash, password)
	} else {
		// Keep the work factor comparable for unknown accounts without exposing
		// whether the username exists.
		valid, _ = verifyPassword(dummyPasswordHash(), password)
	}
	if normalizeErr != nil || !valid {
		s.render(w, http.StatusUnauthorized, "login.html", map[string]any{"Error": "账号或密码错误", "RegistrationEnabled": settings.RegistrationEnabled, "AssetVersion": assetVersion})
		return
	}
	if err := s.auth.issue(w, user.ID, user.SessionVersion); err != nil {
		s.logger.Error("issue session", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *server) registerPage(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	if _, err := s.principal(r); err == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !s.runtimeSettings().RegistrationEnabled {
		s.render(w, http.StatusForbidden, "register.html", map[string]any{
			"Error":               "当前未开放注册",
			"TurnstileEnabled":    s.turnstileEnabled(),
			"TurnstileSiteKey":    s.cfg.TurnstileSiteKey,
			"AssetVersion":        assetVersion,
			"RegistrationEnabled": false,
		})
		return
	}
	s.render(w, http.StatusOK, "register.html", map[string]any{
		"Error":               "",
		"TurnstileEnabled":    s.turnstileEnabled(),
		"TurnstileSiteKey":    s.cfg.TurnstileSiteKey,
		"Values":              authFormValues{},
		"AssetVersion":        assetVersion,
		"RegistrationEnabled": true,
	})
}

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	settings := s.runtimeSettings()
	if !settings.RegistrationEnabled {
		s.render(w, http.StatusForbidden, "register.html", map[string]any{
			"Error": "当前未开放注册", "TurnstileEnabled": s.turnstileEnabled(), "TurnstileSiteKey": s.cfg.TurnstileSiteKey,
			"AssetVersion":        assetVersion,
			"RegistrationEnabled": false,
		})
		return
	}
	if !s.allowRateWindow(w, r, "register", settings.RegisterRatePerHour, rateLimitBurst(settings.RegisterRatePerHour), time.Hour) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.renderRegisterError(w, http.StatusBadRequest, "注册请求无效", "")
		return
	}
	usernameRaw := strings.TrimSpace(r.FormValue("username"))
	usernameKey, err := normalizeUsername(usernameRaw)
	if err != nil {
		s.renderRegisterError(w, http.StatusBadRequest, "账号格式不符合要求", usernameRaw)
		return
	}
	password := r.FormValue("password")
	if err := validatePassword(password); err != nil {
		s.renderRegisterError(w, http.StatusBadRequest, "密码长度必须为 12 到 128 字节", usernameRaw)
		return
	}
	if password != r.FormValue("password_confirm") {
		s.renderRegisterError(w, http.StatusBadRequest, "两次输入的密码不一致", usernameRaw)
		return
	}
	if err := s.verifyChallenge(r, r.FormValue("cf-turnstile-response"), "register"); err != nil {
		s.renderRegisterError(w, http.StatusBadRequest, "人机验证未通过，请重试", usernameRaw)
		return
	}
	hash, err := hashPassword(password)
	if err != nil {
		s.logger.Error("hash registration password", "error", err)
		s.renderRegisterError(w, http.StatusInternalServerError, "注册暂时不可用，请稍后重试", usernameRaw)
		return
	}
	if _, err := s.store.CreateUser(r.Context(), usernameRaw, usernameKey, hash); err != nil {
		if errors.Is(err, ErrUserExists) {
			s.renderRegisterError(w, http.StatusConflict, "该账号已存在", usernameRaw)
			return
		}
		s.logger.Error("create user", "error", err)
		s.renderRegisterError(w, http.StatusInternalServerError, "注册暂时不可用，请稍后重试", usernameRaw)
		return
	}
	http.Redirect(w, r, "/login?registered=1", http.StatusSeeOther)
}

func (s *server) renderRegisterError(w http.ResponseWriter, status int, message, username string) {
	s.render(w, status, "register.html", map[string]any{
		"Error":               message,
		"TurnstileEnabled":    s.turnstileEnabled(),
		"TurnstileSiteKey":    s.cfg.TurnstileSiteKey,
		"Values":              authFormValues{Username: username},
		"AssetVersion":        assetVersion,
		"RegistrationEnabled": true,
	})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	s.auth.clear(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *server) dashboard(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	identity, ok := principalFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "index.html", map[string]any{
		"Username":           identity.User.Username,
		"Role":               identity.User.Role,
		"TurnstileSiteKey":   s.cfg.TurnstileSiteKey,
		"CanManageDomains":   identity.Actor.HasPermission(PermissionDomainsManage),
		"CanManageSettings":  identity.Actor.HasPermission(PermissionSettingsManage),
		"CanCreatePermanent": identity.Actor.HasPermission(PermissionLinksPermanent),
		"Permissions":        dashboardPermissionData{MaxExpirationDays: 365},
		"AssetVersion":       assetVersion,
	})
}

func (s *server) turnstileEnabled() bool { return s.cfg.TurnstileSecretKey != "" }

func (s *server) verifyChallenge(r *http.Request, token, action string) error {
	return s.challenge.Verify(r.Context(), token, clientAddress(s, r), action)
}

var dummyHashOnce sync.Once
var dummyHash string

func dummyPasswordHash() string {
	dummyHashOnce.Do(func() {
		// This constant is only used to equalize unknown-user login work.
		dummyHash, _ = hashPassword("dummy-password-for-timing")
	})
	return dummyHash
}
