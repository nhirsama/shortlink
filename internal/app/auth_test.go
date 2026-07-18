package app

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSessionLifecycle(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	manager := newSessionManager(testConfig("unused.db"))
	manager.now = func() time.Time { return now }

	if !manager.credentialsMatch("admin", "admin-password") {
		t.Fatal("configured credentials did not match")
	}
	if manager.credentialsMatch("admin", "wrong-password") {
		t.Fatal("incorrect password matched")
	}

	recorder := httptest.NewRecorder()
	if err := manager.issue(recorder); err != nil {
		t.Fatalf("issue: %v", err)
	}
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("issued cookies = %d, want 1", len(cookies))
	}
	claims, err := manager.verify(cookies[0].Value)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.Username != manager.username || claims.Expires != now.Add(manager.ttl).Unix() || claims.Nonce == "" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	manager.now = func() time.Time { return now.Add(manager.ttl) }
	if _, err := manager.verify(cookies[0].Value); !errors.Is(err, errInvalidSession) {
		t.Fatalf("expired token error = %v, want errInvalidSession", err)
	}
	if _, err := manager.verify(cookies[0].Value + ".extra"); !errors.Is(err, errInvalidSession) {
		t.Fatalf("malformed token error = %v, want errInvalidSession", err)
	}
}
