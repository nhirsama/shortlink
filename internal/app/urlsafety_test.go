package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGoogleSafeBrowsingCheckerBlocksMatches(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || request.URL.Query().Get("key") != "google-key" {
			return testHTTPResponse(http.StatusBadRequest, `{}`), nil
		}
		var payload googleSafeBrowsingRequest
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			return testHTTPResponse(http.StatusBadRequest, `{}`), nil
		}
		if len(payload.ThreatInfo.ThreatEntries) != 1 || payload.ThreatInfo.ThreatEntries[0].URL != "https://malware.test/payload" {
			return testHTTPResponse(http.StatusBadRequest, `{}`), nil
		}
		return testHTTPResponse(http.StatusOK, `{"matches":[{"threatType":"MALWARE"},{"threatType":"SOCIAL_ENGINEERING"}]}`), nil
	})}
	checker, err := newGoogleSafeBrowsingChecker("google-key", client, "https://safe-browsing.test/v4/threatMatches:find")
	if err != nil {
		t.Fatal(err)
	}
	verdict, err := checker.Check(context.Background(), "https://malware.test/payload")
	if err != nil {
		t.Fatal(err)
	}
	if !verdict.Unsafe || verdict.Provider != "google_safe_browsing" || len(verdict.Threats) != 2 {
		t.Fatalf("verdict = %+v", verdict)
	}
}

func TestGoogleSafeBrowsingCheckerHandlesSafeAndUnavailableResponses(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		wantErr bool
	}{
		{name: "no matches", status: http.StatusOK, body: `{}`},
		{name: "service error", status: http.StatusBadGateway, body: `{}`, wantErr: true},
		{name: "invalid JSON", status: http.StatusOK, body: `{`, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return testHTTPResponse(test.status, test.body), nil
			})}
			checker, err := newGoogleSafeBrowsingChecker("google-key", client, "https://safe-browsing.test/check")
			if err != nil {
				t.Fatal(err)
			}
			verdict, err := checker.Check(context.Background(), "https://example.com")
			if (err != nil) != test.wantErr {
				t.Fatalf("Check error = %v, wantErr %t", err, test.wantErr)
			}
			if verdict.Unsafe {
				t.Fatalf("safe verdict = %+v", verdict)
			}
		})
	}
}

func TestGoogleSafeBrowsingCheckerDoesNotExposeAPIKeyInErrors(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection refused")
	})}
	checker, err := newGoogleSafeBrowsingChecker("secret-google-key", client, "https://safe-browsing.test/check")
	if err != nil {
		t.Fatal(err)
	}
	_, err = checker.Check(context.Background(), "https://example.com")
	if err == nil || strings.Contains(err.Error(), "secret-google-key") || strings.Contains(err.Error(), "?key=") {
		t.Fatalf("sanitized error = %q", err)
	}
}

func TestURLHausCheckerBlocksKnownURLs(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("Auth-Key") != "urlhaus-key" || request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			return testHTTPResponse(http.StatusBadRequest, `{}`), nil
		}
		if err := request.ParseForm(); err != nil || request.PostForm.Get("url") != "https://payload.test/file.exe" {
			return testHTTPResponse(http.StatusBadRequest, `{}`), nil
		}
		return testHTTPResponse(http.StatusOK, `{"query_status":"ok","threat":"malware_download","url_status":"online","tags":["exe"]}`), nil
	})}
	checker, err := newURLHausChecker("urlhaus-key", client, "https://urlhaus.test/v1/url/")
	if err != nil {
		t.Fatal(err)
	}
	verdict, err := checker.Check(context.Background(), "https://payload.test/file.exe")
	if err != nil {
		t.Fatal(err)
	}
	if !verdict.Unsafe || verdict.Provider != "urlhaus" || len(verdict.Threats) != 3 {
		t.Fatalf("verdict = %+v", verdict)
	}
}

func TestURLHausCheckerAllowsUnknownURLs(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return testHTTPResponse(http.StatusOK, `{"query_status":"no_results"}`), nil
	})}
	checker, err := newURLHausChecker("urlhaus-key", client, "https://urlhaus.test/v1/url/")
	if err != nil {
		t.Fatal(err)
	}
	verdict, err := checker.Check(context.Background(), "https://example.com")
	if err != nil || verdict.Unsafe {
		t.Fatalf("Check = (%+v, %v)", verdict, err)
	}
}

func TestLocalURLSafetyPolicy(t *testing.T) {
	policy := urlSafetyPolicy{
		BlockPrivateHosts: true,
		BlockedHosts:      []string{"blocked.test"},
	}
	tests := []struct {
		target string
		unsafe bool
	}{
		{target: "https://example.com/article"},
		{target: "https://[2606:4700:4700::1111]/dns-query"},
		{target: "http://127.0.0.1/admin", unsafe: true},
		{target: "http://127.1/admin", unsafe: true},
		{target: "http://0x7f.0.0.1/admin", unsafe: true},
		{target: "http://[::1]/admin", unsafe: true},
		{target: "https://service.internal/path", unsafe: true},
		{target: "https://blocked.test/path", unsafe: true},
		{target: "https://cdn.blocked.test/path", unsafe: true},
		{target: "https://notblocked.test/path"},
	}
	for _, test := range tests {
		t.Run(test.target, func(t *testing.T) {
			verdict, err := checkLocalURLSafety(test.target, policy)
			if err != nil {
				t.Fatal(err)
			}
			if verdict.Unsafe != test.unsafe {
				t.Fatalf("verdict = %+v, want unsafe %t", verdict, test.unsafe)
			}
		})
	}
}

func TestNormalizeURLSafetyBlockedHosts(t *testing.T) {
	normalized, hosts, err := normalizeURLSafetyBlockedHosts("*.Malware.Test, malware.test\n[::1]")
	if err != nil {
		t.Fatal(err)
	}
	if normalized != "malware.test,::1" || len(hosts) != 2 {
		t.Fatalf("normalized hosts = (%q, %v)", normalized, hosts)
	}
	if _, _, err := normalizeURLSafetyBlockedHosts("https://malware.test"); err == nil {
		t.Fatal("URL was accepted as a blocked host")
	}
}

func TestNormalizeGoogleSafeBrowsingAPIKey(t *testing.T) {
	key, err := normalizeGoogleSafeBrowsingAPIKey("  google-key  ")
	if err != nil || key != "google-key" {
		t.Fatalf("normalize key = (%q, %v)", key, err)
	}
	if _, err := normalizeGoogleSafeBrowsingAPIKey("secret\nkey"); err == nil {
		t.Fatal("API key containing a newline was accepted")
	}
}

type stubURLSafetyChecker struct {
	verdict urlSafetyVerdict
	err     error
	calls   int
}

func (c *stubURLSafetyChecker) Check(context.Context, string) (urlSafetyVerdict, error) {
	c.calls++
	return c.verdict, c.err
}

func TestServerURLSafetyFailurePolicy(t *testing.T) {
	tests := []struct {
		name       string
		settings   runtimeSettings
		checker    *stubURLSafetyChecker
		wantAllow  bool
		wantStatus int
	}{
		{
			name:       "unsafe verdict",
			settings:   defaultRuntimeSettings(),
			checker:    &stubURLSafetyChecker{verdict: urlSafetyVerdict{Unsafe: true, Provider: "test"}},
			wantStatus: http.StatusUnprocessableEntity,
		},
		{
			name:       "unavailable fail closed",
			settings:   defaultRuntimeSettings(),
			checker:    &stubURLSafetyChecker{err: errors.New("service unavailable")},
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name: "unavailable fail open",
			settings: func() runtimeSettings {
				settings := defaultRuntimeSettings()
				settings.URLSafetyFailClosed = false
				return settings
			}(),
			checker:   &stubURLSafetyChecker{err: errors.New("service unavailable")},
			wantAllow: true,
		},
		{
			name: "disabled",
			settings: func() runtimeSettings {
				settings := defaultRuntimeSettings()
				settings.URLSafetyEnabled = false
				return settings
			}(),
			checker:   &stubURLSafetyChecker{verdict: urlSafetyVerdict{Unsafe: true}},
			wantAllow: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := &server{
				urlSafety: test.checker,
				settings:  test.settings,
				logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			request := httptest.NewRequest(http.MethodPost, "https://short.test/api/links", nil)
			recorder := httptest.NewRecorder()
			allowed := s.allowSafeTarget(recorder, request, "https://example.com/path")
			if allowed != test.wantAllow {
				t.Fatalf("allowed = %t, want %t", allowed, test.wantAllow)
			}
			if test.wantStatus != 0 && recorder.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d body=%s", recorder.Code, test.wantStatus, recorder.Body.String())
			}
			if test.name == "disabled" && test.checker.calls != 0 {
				t.Fatalf("disabled checker calls = %d", test.checker.calls)
			}
		})
	}
}

func TestCompositeURLSafetyCheckerPrefersUnsafeVerdict(t *testing.T) {
	checker := &compositeURLSafetyChecker{checkers: []urlSafetyChecker{
		&stubURLSafetyChecker{err: errors.New("provider unavailable")},
		&stubURLSafetyChecker{verdict: urlSafetyVerdict{Unsafe: true, Provider: "other_provider"}},
	}}
	verdict, err := checker.Check(context.Background(), "https://malware.test")
	if err != nil || !verdict.Unsafe || verdict.Provider != "other_provider" {
		t.Fatalf("Check = (%+v, %v)", verdict, err)
	}
}

func decodeAPIErrorCode(t *testing.T, body io.Reader) string {
	t.Helper()
	var response struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	return response.Error.Code
}

func TestLinkWritesRejectUnsafeTargets(t *testing.T) {
	store := testStore(t)
	cfg := testConfig(storePath(t))
	handler, err := NewHandler(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	cookie := loginCookie(t, handler, cfg.AdminUsername, cfg.AdminPassword)

	response := perform(t, handler, http.MethodPost, "/api/links",
		strings.NewReader(`{"target_url":"http://127.0.0.1/private"}`), "application/json", cookie)
	if response.StatusCode != http.StatusUnprocessableEntity || decodeAPIErrorCode(t, response.Body) != "unsafe_url" {
		response.Body.Close()
		t.Fatalf("unsafe create status=%d", response.StatusCode)
	}
	response.Body.Close()

	response = perform(t, handler, http.MethodPost, "/api/links",
		strings.NewReader(`{"target_url":"https://example.com/safe"}`), "application/json", cookie)
	if response.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("safe create status=%d body=%s", response.StatusCode, body)
	}
	var created linkResponse
	if err := json.NewDecoder(response.Body).Decode(&created); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()

	response = perform(t, handler, http.MethodPut, "/api/links/"+created.Code,
		strings.NewReader(`{"target_url":"http://10.0.0.1/admin","enabled":true}`), "application/json", cookie)
	if response.StatusCode != http.StatusUnprocessableEntity || decodeAPIErrorCode(t, response.Body) != "unsafe_url" {
		response.Body.Close()
		t.Fatalf("unsafe update status=%d", response.StatusCode)
	}
	response.Body.Close()

	persisted, err := store.GetLink(context.Background(), created.Code)
	if err != nil || persisted.TargetURL != "https://example.com/safe" {
		t.Fatalf("persisted link = (%+v, %v)", persisted, err)
	}
}

func TestURLSafetySettingsApplyWithoutRestart(t *testing.T) {
	store := testStore(t)
	cfg := testConfig(storePath(t))
	handler, err := NewHandler(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	cookie := loginCookie(t, handler, cfg.AdminUsername, cfg.AdminPassword)
	settingsBody := `{
		"url_safety_enabled":true,
		"url_safety_fail_closed":false,
		"url_safety_block_private_hosts":true,
		"url_safety_blocked_hosts":"*.Blocked.Test, blocked.test"
	}`
	response := perform(t, handler, http.MethodPut, "/api/admin/settings",
		strings.NewReader(settingsBody), "application/json", cookie)
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("settings update status=%d body=%s", response.StatusCode, body)
	}
	var updated struct {
		Settings map[string]any `json:"settings"`
	}
	if err := json.NewDecoder(response.Body).Decode(&updated); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if updated.Settings[settingURLSafetyBlockedHosts] != "blocked.test" ||
		updated.Settings[settingURLSafetyFailClosed] != false {
		t.Fatalf("updated safety settings = %#v", updated.Settings)
	}

	response = perform(t, handler, http.MethodPost, "/api/links",
		strings.NewReader(`{"target_url":"https://cdn.blocked.test/payload"}`), "application/json", cookie)
	if response.StatusCode != http.StatusUnprocessableEntity || decodeAPIErrorCode(t, response.Body) != "unsafe_url" {
		response.Body.Close()
		t.Fatalf("blocked host create status=%d", response.StatusCode)
	}
	response.Body.Close()
}

func TestURLSafetyProviderSettingsAreWriteOnly(t *testing.T) {
	store := testStore(t)
	cfg := testConfig(storePath(t))
	handler, err := NewHandler(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	cookie := loginCookie(t, handler, cfg.AdminUsername, cfg.AdminPassword)

	response := perform(t, handler, http.MethodPut, "/api/admin/settings",
		strings.NewReader(`{"url_safety_google_api_key":"secret-google-key","url_safety_urlhaus_auth_key":"secret-urlhaus-key","url_safety_urlhaus_enabled":true}`),
		"application/json", cookie)
	settings := decodeSettingsResponse(t, response, http.StatusOK)
	if _, exposed := settings[settingURLSafetyGoogleAPIKey]; exposed {
		t.Fatalf("Google API key field was exposed: %#v", settings)
	}
	if _, exposed := settings[settingURLSafetyURLHausAuthKey]; exposed {
		t.Fatalf("URLhaus Auth-Key field was exposed: %#v", settings)
	}
	if settings[settingURLSafetyKeyConfigured] != true || settings[settingURLSafetyURLHausKeySet] != true || settings[settingURLSafetyURLHausEnabled] != true {
		t.Fatalf("provider settings = %#v", settings)
	}
	persisted, err := store.GetSetting(context.Background(), settingURLSafetyGoogleAPIKey)
	if err != nil || persisted.Value != "secret-google-key" {
		t.Fatalf("persisted Google API key = (%q, %v)", persisted.Value, err)
	}
	persistedURLHaus, err := store.GetSetting(context.Background(), settingURLSafetyURLHausAuthKey)
	if err != nil || persistedURLHaus.Value != "secret-urlhaus-key" {
		t.Fatalf("persisted URLhaus Auth-Key = (%q, %v)", persistedURLHaus.Value, err)
	}

	response = perform(t, handler, http.MethodGet, "/api/admin/settings", nil, "", cookie)
	settings = decodeSettingsResponse(t, response, http.StatusOK)
	if _, exposed := settings[settingURLSafetyGoogleAPIKey]; exposed {
		t.Fatalf("Google API key field was exposed by GET: %#v", settings)
	}
	if _, exposed := settings[settingURLSafetyURLHausAuthKey]; exposed {
		t.Fatalf("URLhaus Auth-Key field was exposed by GET: %#v", settings)
	}
	if settings[settingURLSafetyKeyConfigured] != true || settings[settingURLSafetyURLHausKeySet] != true {
		t.Fatalf("configured state = %#v", settings[settingURLSafetyKeyConfigured])
	}

	response = perform(t, handler, http.MethodPut, "/api/admin/settings",
		strings.NewReader(`{"url_safety_fail_closed":false}`), "application/json", cookie)
	settings = decodeSettingsResponse(t, response, http.StatusOK)
	persisted, googleErr := store.GetSetting(context.Background(), settingURLSafetyGoogleAPIKey)
	persistedURLHaus, urlHausErr := store.GetSetting(context.Background(), settingURLSafetyURLHausAuthKey)
	if googleErr != nil || urlHausErr != nil || persisted.Value != "secret-google-key" || persistedURLHaus.Value != "secret-urlhaus-key" || settings[settingURLSafetyKeyConfigured] != true || settings[settingURLSafetyURLHausKeySet] != true {
		t.Fatalf("omitted provider keys were not preserved: google=%q urlhaus=%q response=%#v errors=(%v, %v)", persisted.Value, persistedURLHaus.Value, settings, googleErr, urlHausErr)
	}

	response = perform(t, handler, http.MethodPut, "/api/admin/settings",
		strings.NewReader(`{"url_safety_google_api_key":"","url_safety_urlhaus_auth_key":"","url_safety_urlhaus_enabled":false}`), "application/json", cookie)
	settings = decodeSettingsResponse(t, response, http.StatusOK)
	persisted, googleErr = store.GetSetting(context.Background(), settingURLSafetyGoogleAPIKey)
	persistedURLHaus, urlHausErr = store.GetSetting(context.Background(), settingURLSafetyURLHausAuthKey)
	if googleErr != nil || urlHausErr != nil || persisted.Value != "" || persistedURLHaus.Value != "" || settings[settingURLSafetyKeyConfigured] != false || settings[settingURLSafetyURLHausKeySet] != false || settings[settingURLSafetyURLHausEnabled] != false {
		t.Fatalf("provider keys were not cleared: google=%q urlhaus=%q response=%#v errors=(%v, %v)", persisted.Value, persistedURLHaus.Value, settings, googleErr, urlHausErr)
	}
}

func TestURLHausCannotBeEnabledWithoutAuthKey(t *testing.T) {
	store := testStore(t)
	cfg := testConfig(storePath(t))
	handler, err := NewHandler(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	cookie := loginCookie(t, handler, cfg.AdminUsername, cfg.AdminPassword)
	response := perform(t, handler, http.MethodPut, "/api/admin/settings",
		strings.NewReader(`{"url_safety_urlhaus_enabled":true}`), "application/json", cookie)
	if response.StatusCode != http.StatusBadRequest {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("enable URLhaus without key status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()
	persisted, err := store.GetSetting(context.Background(), settingURLSafetyURLHausEnabled)
	if err != nil || persisted.Value != "false" {
		t.Fatalf("invalid URLhaus setting was persisted: (%q, %v)", persisted.Value, err)
	}
}

func TestRefreshRuntimeSettingsRebuildsURLSafetyChecker(t *testing.T) {
	store := testStore(t)
	s := &server{
		store:     store,
		settings:  defaultRuntimeSettings(),
		urlSafety: noopURLSafetyChecker{},
	}
	if err := store.UpdateSettings(context.Background(), map[string]string{
		settingURLSafetyGoogleAPIKey:   "google-key",
		settingURLSafetyURLHausAuthKey: "urlhaus-key",
		settingURLSafetyURLHausEnabled: "true",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.refreshRuntimeSettings(context.Background()); err != nil {
		t.Fatal(err)
	}
	settings, checker := s.urlSafetyRuntime()
	if settings.URLSafetyGoogleAPIKey != "google-key" || !settings.URLSafetyURLHausEnabled {
		t.Fatalf("runtime provider settings = %+v", settings)
	}
	composite, ok := checker.(*compositeURLSafetyChecker)
	if !ok || len(composite.checkers) != 2 {
		t.Fatalf("runtime checker = %#v", checker)
	}
	var googleConfigured, urlHausConfigured bool
	for _, provider := range composite.checkers {
		switch provider := provider.(type) {
		case *googleSafeBrowsingChecker:
			googleConfigured = provider.apiKey == "google-key"
		case *urlHausChecker:
			urlHausConfigured = provider.authKey == "urlhaus-key"
		}
	}
	if !googleConfigured || !urlHausConfigured {
		t.Fatalf("provider checkers = %#v", composite.checkers)
	}

	if err := store.UpdateSettings(context.Background(), map[string]string{
		settingURLSafetyGoogleAPIKey:   "",
		settingURLSafetyURLHausAuthKey: "",
		settingURLSafetyURLHausEnabled: "false",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.refreshRuntimeSettings(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, checker = s.urlSafetyRuntime()
	if _, ok := checker.(noopURLSafetyChecker); !ok {
		t.Fatalf("cleared provider checker = %#v", checker)
	}
}

func decodeSettingsResponse(t *testing.T, response *http.Response, wantStatus int) map[string]any {
	t.Helper()
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != wantStatus {
		t.Fatalf("settings response status=%d body=%s", response.StatusCode, body)
	}
	if strings.Contains(string(body), "secret-google-key") || strings.Contains(string(body), "secret-urlhaus-key") {
		t.Fatalf("settings response exposed a provider key: %s", body)
	}
	var payload struct {
		Settings map[string]any `json:"settings"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	return payload.Settings
}
