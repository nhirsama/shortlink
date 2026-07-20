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

const sessionCookieName = "shortlink_session"

var errInvalidSession = errors.New("invalid session")

type sessionClaims struct {
	UserID         int64  `json:"uid"`
	SessionVersion int64  `json:"sv"`
	Expires        int64  `json:"exp"`
	Nonce          string `json:"nonce"`
}

type sessionManager struct {
	username           string
	usernameHash       [sha256.Size]byte
	legacyPasswordHash [sha256.Size]byte
	secret             []byte
	ttl                time.Duration
	secure             bool
	now                func() time.Time
}

func newSessionManager(cfg Config) *sessionManager {
	return &sessionManager{
		username:           cfg.AdminUsername,
		usernameHash:       sha256.Sum256([]byte(cfg.AdminUsername)),
		legacyPasswordHash: sha256.Sum256([]byte(cfg.AdminPassword)),
		secret:             []byte(cfg.SessionSecret),
		ttl:                cfg.SessionTTL,
		secure:             cfg.CookieSecure,
		now:                time.Now,
	}
}

// credentialsMatch is retained for source compatibility with the first
// release. Production login resolves a database user and verifies its PBKDF2
// hash instead.
func (s *sessionManager) credentialsMatch(username, password string) bool {
	usernameHash := sha256.Sum256([]byte(username))
	passwordHash := sha256.Sum256([]byte(password))
	return subtle.ConstantTimeCompare(s.usernameHash[:], usernameHash[:]) == 1 &&
		subtle.ConstantTimeCompare(s.legacyPasswordHash[:], passwordHash[:]) == 1
}

func (s *sessionManager) issue(w http.ResponseWriter, identity ...int64) error {
	userID, sessionVersion := int64(1), int64(1)
	if len(identity) >= 2 {
		userID, sessionVersion = identity[0], identity[1]
	}
	nonce := make([]byte, 18)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	claims := sessionClaims{
		UserID:         userID,
		SessionVersion: sessionVersion,
		Expires:        s.now().Add(s.ttl).Unix(),
		Nonce:          base64.RawURLEncoding.EncodeToString(nonce),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return err
	}

	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte(encodedPayload))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    encodedPayload + "." + signature,
		Path:     "/",
		MaxAge:   int(s.ttl.Seconds()),
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func (s *sessionManager) authenticated(r *http.Request) bool {
	_, err := s.claims(r)
	return err == nil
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

func (s *sessionManager) claims(r *http.Request) (sessionClaims, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return sessionClaims{}, errInvalidSession
	}
	return s.verify(cookie.Value)
}

func (s *sessionManager) verify(token string) (sessionClaims, error) {
	payloadPart, signaturePart, found := strings.Cut(token, ".")
	if !found || payloadPart == "" || signaturePart == "" {
		return sessionClaims{}, errInvalidSession
	}

	providedSignature, err := base64.RawURLEncoding.DecodeString(signaturePart)
	if err != nil {
		return sessionClaims{}, errInvalidSession
	}
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte(payloadPart))
	if !hmac.Equal(providedSignature, mac.Sum(nil)) {
		return sessionClaims{}, errInvalidSession
	}

	payload, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return sessionClaims{}, errInvalidSession
	}
	var claims sessionClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return sessionClaims{}, errInvalidSession
	}
	if claims.UserID <= 0 || claims.SessionVersion <= 0 || claims.Expires <= s.now().Unix() || claims.Nonce == "" {
		return sessionClaims{}, errInvalidSession
	}
	return claims, nil
}
