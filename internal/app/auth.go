package app

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

const sessionCookieName = "shortlink_admin"

var errInvalidSession = errors.New("invalid session")

type sessionClaims struct {
	Username string `json:"u"`
	Expires  int64  `json:"e"`
	Nonce    string `json:"n"`
}

type sessionManager struct {
	username string
	password string
	secret   []byte
	ttl      time.Duration
	secure   bool
	now      func() time.Time
}

func newSessionManager(cfg Config) *sessionManager {
	return &sessionManager{
		username: cfg.AdminUsername,
		password: cfg.AdminPassword,
		secret:   []byte(cfg.SessionSecret),
		ttl:      cfg.SessionTTL,
		secure:   cfg.CookieSecure,
		now:      time.Now,
	}
}

func (s *sessionManager) credentialsMatch(username, password string) bool {
	expectedUser := sha256.Sum256([]byte(s.username))
	actualUser := sha256.Sum256([]byte(username))
	expectedPassword := sha256.Sum256([]byte(s.password))
	actualPassword := sha256.Sum256([]byte(password))
	return subtle.ConstantTimeCompare(expectedUser[:], actualUser[:]) == 1 &&
		subtle.ConstantTimeCompare(expectedPassword[:], actualPassword[:]) == 1
}

func (s *sessionManager) issue(w http.ResponseWriter) error {
	nonce := make([]byte, 18)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	claims := sessionClaims{
		Username: s.username,
		Expires:  s.now().Add(s.ttl).Unix(),
		Nonce:    base64.RawURLEncoding.EncodeToString(nonce),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return err
	}

	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(encodedPayload))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	token := encodedPayload + "." + signature

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(s.ttl.Seconds()),
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func (s *sessionManager) clear(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *sessionManager) authenticated(r *http.Request) bool {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	_, err = s.verify(cookie.Value)
	return err == nil
}

func (s *sessionManager) verify(token string) (sessionClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return sessionClaims{}, errInvalidSession
	}

	providedSignature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return sessionClaims{}, errInvalidSession
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(parts[0]))
	if !hmac.Equal(providedSignature, mac.Sum(nil)) {
		return sessionClaims{}, errInvalidSession
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return sessionClaims{}, errInvalidSession
	}
	var claims sessionClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return sessionClaims{}, errInvalidSession
	}
	if claims.Username != s.username || claims.Expires <= s.now().Unix() || claims.Nonce == "" {
		return sessionClaims{}, errInvalidSession
	}
	return claims, nil
}
