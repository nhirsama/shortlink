package app

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLinkLifecycle(t *testing.T) {
	t.Parallel()
	store := testStore(t)
	cfg := testConfig(storePath(t))
	handler, err := NewHandler(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	response := perform(t, handler, http.MethodGet, "/", nil, "", "")
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/login" {
		response.Body.Close()
		t.Fatalf("unauthenticated root: status=%d location=%s", response.StatusCode, response.Header.Get("Location"))
	}
	response.Body.Close()

	form := url.Values{"username": {cfg.AdminUsername}, "password": {cfg.AdminPassword}}
	response = perform(t, handler, http.MethodPost, "/login", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", "")
	if response.StatusCode != http.StatusSeeOther {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("login: status=%d body=%s", response.StatusCode, body)
	}
	cookies := response.Cookies()
	response.Body.Close()
	if len(cookies) != 1 {
		t.Fatalf("login cookies = %d", len(cookies))
	}
	cookie := cookies[0].Name + "=" + cookies[0].Value

	response = perform(t, handler, http.MethodGet, "/", nil, "", cookie)
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		t.Fatalf("authenticated root: status=%d", response.StatusCode)
	}
	response.Body.Close()

	response = perform(t, handler, http.MethodPost, "/api/links", strings.NewReader(`{"target_url":"https://example.com/old"}`), "application/json", cookie)
	if response.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("create: status=%d body=%s", response.StatusCode, body)
	}
	var created linkResponse
	if err := json.NewDecoder(response.Body).Decode(&created); err != nil {
		response.Body.Close()
		t.Fatalf("decode create: %v", err)
	}
	response.Body.Close()
	if !validShortCode(created.Code) || len(created.Code) != shortCodeLength {
		t.Fatalf("short code = %q", created.Code)
	}
	if created.ShortURL != cfg.PublicBaseURL+"/"+created.Code {
		t.Fatalf("short URL = %q", created.ShortURL)
	}

	response = perform(t, handler, http.MethodGet, "/"+created.Code, nil, "", "")
	if response.StatusCode != http.StatusFound || response.Header.Get("Location") != "https://example.com/old" {
		response.Body.Close()
		t.Fatalf("redirect: status=%d location=%s", response.StatusCode, response.Header.Get("Location"))
	}
	if response.Header.Get("Cache-Control") != "no-cache" || response.Header.Get("Cloudflare-CDN-Cache-Control") == "" {
		response.Body.Close()
		t.Fatalf("redirect cache headers: %#v", response.Header)
	}
	response.Body.Close()

	response = perform(t, handler, http.MethodPut, "/api/links/"+created.Code, strings.NewReader(`{"target_url":"https://example.com/new","enabled":false}`), "application/json", cookie)
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("update: status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()

	response = perform(t, handler, http.MethodGet, "/"+created.Code, nil, "", "")
	if response.StatusCode != http.StatusGone {
		response.Body.Close()
		t.Fatalf("disabled redirect: status=%d", response.StatusCode)
	}
	response.Body.Close()

	response = perform(t, handler, http.MethodGet, created.QRURL, nil, "", cookie)
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "image/png" {
		response.Body.Close()
		t.Fatalf("qr: status=%d content-type=%s", response.StatusCode, response.Header.Get("Content-Type"))
	}
	pngHeader := make([]byte, 8)
	if _, err := io.ReadFull(response.Body, pngHeader); err != nil {
		response.Body.Close()
		t.Fatalf("read qr: %v", err)
	}
	response.Body.Close()
	if !bytes.Equal(pngHeader, []byte{137, 80, 78, 71, 13, 10, 26, 10}) {
		t.Fatalf("invalid png header: %v", pngHeader)
	}

	response = perform(t, handler, http.MethodDelete, "/api/links/"+created.Code, nil, "", cookie)
	if response.StatusCode != http.StatusNoContent {
		response.Body.Close()
		t.Fatalf("delete: status=%d", response.StatusCode)
	}
	response.Body.Close()
}

func TestFavicon(t *testing.T) {
	t.Parallel()
	store := testStore(t)
	handler, err := NewHandler(testConfig(storePath(t)), store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	response := perform(t, handler, http.MethodGet, "/favicon.ico", nil, "", "")
	if response.StatusCode != http.StatusTemporaryRedirect || response.Header.Get("Location") != "/static/favicon.svg?v="+assetVersion {
		response.Body.Close()
		t.Fatalf("favicon redirect: status=%d location=%q", response.StatusCode, response.Header.Get("Location"))
	}
	response.Body.Close()

	response = perform(t, handler, http.MethodGet, "/static/favicon.svg", nil, "", "")
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read favicon: %v", err)
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("favicon asset: status=%d content-type=%q", response.StatusCode, response.Header.Get("Content-Type"))
	}
	if !bytes.Contains(body, []byte(`color="#2565cf"`)) {
		t.Fatalf("favicon does not contain the configured brand color")
	}

	response = perform(t, handler, http.MethodGet, "/login", nil, "", "")
	defer response.Body.Close()
	body, err = io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read login page: %v", err)
	}
	if response.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`class="brand-mark-image"`)) {
		t.Fatalf("login page does not use the favicon as its brand mark")
	}
}

func TestInvalidTargetURL(t *testing.T) {
	store := testStore(t)
	cfg := testConfig(storePath(t))
	handler, err := NewHandler(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	form := url.Values{"username": {cfg.AdminUsername}, "password": {cfg.AdminPassword}}
	response := perform(t, handler, http.MethodPost, "/login", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", "")
	cookies := response.Cookies()
	response.Body.Close()
	if len(cookies) != 1 {
		t.Fatal("login did not set a session cookie")
	}
	cookie := cookies[0].Name + "=" + cookies[0].Value

	response = perform(t, handler, http.MethodPost, "/api/links", strings.NewReader(`{"target_url":"javascript:alert(1)"}`), "application/json", cookie)
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid URL status=%d", response.StatusCode)
	}
}

func TestLoginDoesNotValidateOriginHeaders(t *testing.T) {
	store := testStore(t)
	cfg := testConfig(storePath(t))
	handler, err := NewHandler(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "http://origin.internal/login", strings.NewReader("username=admin&password=admin-password"))
	request.Host = "origin.internal"
	request.Header.Set("Origin", "https://another-host.example")
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("login status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if len(recorder.Result().Cookies()) != 1 {
		t.Fatal("login did not set a session cookie")
	}
}

func testConfig(databasePath string) Config {
	return Config{
		Addr:              "127.0.0.1:0",
		DatabasePath:      databasePath,
		PublicBaseURL:     "https://short.example.test",
		AdminUsername:     "admin",
		AdminPassword:     "admin-password",
		SessionSecret:     "12345678901234567890123456789012",
		ShortCodeSecret:   "abcdefghijklmnopqrstuvwxyz123456",
		CookieSecure:      false,
		SessionTTL:        time.Hour,
		CloudflareEdgeTTL: 5 * time.Minute,
		TurnstileRequired: false,
	}
}

func storePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "links.db")
}

func testStore(t *testing.T) *Store {
	t.Helper()
	store, err := OpenStore(storePath(t))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func perform(t *testing.T, handler http.Handler, method, path string, body io.Reader, contentType, cookie string) *http.Response {
	t.Helper()
	request := httptest.NewRequest(method, "http://short.example.test"+path, body)
	request.Host = "short.example.test"
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if cookie != "" {
		request.Header.Set("Cookie", cookie)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder.Result()
}
