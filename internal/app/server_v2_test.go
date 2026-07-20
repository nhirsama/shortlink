package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRegistrationDomainPermissionsAndExpiry(t *testing.T) {
	store := testStore(t)
	cfg := testConfig(storePath(t))
	handler, err := NewHandler(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	adminCookie := loginCookie(t, handler, cfg.AdminUsername, cfg.AdminPassword)
	publicID := createDomainForTest(t, handler, adminCookie, `{"base_url":"https://public.test","access_scope":"public","enabled":true}`)
	adminOnlyID := createDomainForTest(t, handler, adminCookie, `{"base_url":"https://admin.test","access_scope":"admin","enabled":true}`)
	if publicID == adminOnlyID {
		t.Fatal("domain IDs should differ")
	}

	registerForm := url.Values{
		"username":         {"alice"},
		"password":         {"alice-password-12"},
		"password_confirm": {"alice-password-12"},
	}
	response := perform(t, handler, http.MethodPost, "/register", strings.NewReader(registerForm.Encode()), "application/x-www-form-urlencoded", "")
	if response.StatusCode != http.StatusSeeOther {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("register status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()
	userCookie := loginCookie(t, handler, "alice", "alice-password-12")

	response = perform(t, handler, http.MethodGet, "/api/domains", nil, "", userCookie)
	var available struct {
		Items []Domain `json:"items"`
	}
	if err := json.NewDecoder(response.Body).Decode(&available); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if len(available.Items) != 2 || available.Items[0].ID == adminOnlyID || available.Items[1].ID == adminOnlyID {
		t.Fatalf("user available domains = %+v", available.Items)
	}

	createBody := `{"target_url":"https://target.test/alice","domain_id":` + intString(publicID) + `,"expires_in_days":1}`
	response = perform(t, handler, http.MethodPost, "/api/links", strings.NewReader(createBody), "application/json", userCookie)
	if response.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("user create status=%d body=%s", response.StatusCode, body)
	}
	var userLink linkResponse
	if err := json.NewDecoder(response.Body).Decode(&userLink); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()

	response = perform(t, handler, http.MethodPost, "/api/links", strings.NewReader(`{"target_url":"https://target.test/permanent","domain_id":`+intString(publicID)+`,"permanent":true}`), "application/json", userCookie)
	if response.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("user permanent status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()

	response = perform(t, handler, http.MethodGet, "/api/links/"+userLink.Code, nil, "", adminCookie)
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		t.Fatalf("admin get user link status=%d", response.StatusCode)
	}
	response.Body.Close()

	response = perform(t, handler, http.MethodGet, "/"+userLink.Code, nil, "", "")
	if response.StatusCode != http.StatusNotFound {
		response.Body.Close()
		t.Fatalf("wrong host redirect status=%d", response.StatusCode)
	}
	response.Body.Close()

	// Resolve on the configured host, then soft-delete the domain. Existing
	// links remain visible to their owner but no longer redirect.
	request := httptestRequestWithHost(http.MethodGet, "https://public.test/"+userLink.Code, "public.test")
	recorder := httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusFound {
		t.Fatalf("configured host redirect status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("Location") != "https://target.test/alice" {
		t.Fatalf("redirect location=%q", recorder.Header().Get("Location"))
	}

	response = perform(t, handler, http.MethodDelete, "/api/admin/domains/"+intString(publicID), nil, "", adminCookie)
	if response.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("delete domain status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()
	response = perform(t, handler, http.MethodGet, "/api/links/"+userLink.Code, nil, "", userCookie)
	var invalid linkResponse
	if err := json.NewDecoder(response.Body).Decode(&invalid); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if invalid.DomainValid || invalid.DomainInvalidReason != "domain_deleted" {
		t.Fatalf("invalid link response = %+v", invalid)
	}

	request = httptestRequestWithHost(http.MethodGet, "https://public.test/"+userLink.Code, "public.test")
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusGone {
		t.Fatalf("deleted domain redirect status=%d", recorder.Code)
	}

	// Admin can still create a permanent link on the restricted domain.
	response = perform(t, handler, http.MethodPost, "/api/links", strings.NewReader(`{"target_url":"https://target.test/admin","domain_id":`+intString(adminOnlyID)+`,"permanent":true}`), "application/json", adminCookie)
	if response.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("admin permanent status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()

	settingsBody := `{"registration_enabled":false,"rate_limit_global_per_minute":0,"rate_limit_login_per_minute":0,"rate_limit_register_per_hour":0,"rate_limit_link_create_per_minute":0,"rate_limit_write_per_minute":0,"cleanup_hour":0,"cloudflare_edge_ttl_seconds":600,"proxy_route_allowed_cidrs":"203.0.113.10"}`
	response = perform(t, handler, http.MethodPut, "/api/admin/settings", strings.NewReader(settingsBody), "application/json", adminCookie)
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("update settings status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()

	// Both roles retain the full 1-365 day range; administrators additionally
	// have the permanent option.
	response = perform(t, handler, http.MethodPost, "/api/links", strings.NewReader(`{"target_url":"https://target.test/admin-year","domain_id":`+intString(adminOnlyID)+`,"expires_in_days":365}`), "application/json", adminCookie)
	if response.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("admin 365-day create status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()
	response = perform(t, handler, http.MethodPost, "/api/links", strings.NewReader(`{"target_url":"https://target.test/user-year","domain_id":`+intString(bootstrapDomainID)+`,"expires_in_days":365}`), "application/json", userCookie)
	if response.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("user 365-day create status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()
	response = perform(t, handler, http.MethodPost, "/api/links", strings.NewReader(`{"target_url":"https://target.test/user-too-long","domain_id":`+intString(bootstrapDomainID)+`,"expires_in_days":366}`), "application/json", userCookie)
	if response.StatusCode != http.StatusBadRequest {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("user too-long create status=%d body=%s", response.StatusCode, body)
	}
	response.Body.Close()
	response = perform(t, handler, http.MethodGet, "/register", nil, "", "")
	if response.StatusCode != http.StatusForbidden {
		response.Body.Close()
		t.Fatalf("disabled registration page status=%d", response.StatusCode)
	}
	response.Body.Close()
}

func TestPrimaryDomainRestrictsOtherHostsToShortLinks(t *testing.T) {
	store := testStore(t)
	if _, err := store.UpdateSetting(context.Background(), settingProxyRouteAllowedCIDRs, "203.0.113.10/32"); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(storePath(t))
	cfg.TrustedProxyCIDRs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	handler, err := NewHandler(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	adminCookie := loginCookie(t, handler, cfg.AdminUsername, cfg.AdminPassword)
	linksDomainID := createDomainForTest(t, handler, adminCookie,
		`{"base_url":"https://links.test","access_scope":"public","enabled":true}`)

	response := perform(t, handler, http.MethodPost, "/api/links",
		strings.NewReader(`{"target_url":"https://target.test/existing","domain_id":`+intString(linksDomainID)+`,"permanent":true}`),
		"application/json", adminCookie)
	if response.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("create link status=%d body=%s", response.StatusCode, body)
	}
	var link linkResponse
	if err := json.NewDecoder(response.Body).Decode(&link); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if link.ShortURL != "https://links.test/"+link.Code {
		t.Fatalf("short URL before primary switch = %q", link.ShortURL)
	}

	response = perform(t, handler, http.MethodPost, "/api/admin/domains",
		strings.NewReader(`{"base_url":"https://main.test","access_scope":"public","enabled":true,"is_primary":true}`),
		"application/json", adminCookie)
	if response.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("create primary domain status=%d body=%s", response.StatusCode, body)
	}
	var primary Domain
	if err := json.NewDecoder(response.Body).Decode(&primary); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if !primary.IsPrimary {
		t.Fatalf("created domain is not primary: %+v", primary)
	}

	request := httptestRequestWithHost(http.MethodGet, "https://links.test/"+link.Code, "links.test")
	recorder := httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusFound || recorder.Header().Get("Location") != "https://target.test/existing" {
		t.Fatalf("existing short link status=%d location=%q body=%s", recorder.Code, recorder.Header().Get("Location"), recorder.Body.String())
	}

	proxyPath := proxyRoutePath("links.test", "/"+link.Code)
	request = httptestRequestWithHost(http.MethodGet, "https://main.test"+proxyPath, "main.test")
	request.RemoteAddr = "10.0.0.4:41234"
	request.Header.Set("CF-Connecting-IP", "203.0.113.10")
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusFound || recorder.Header().Get("Location") != "https://target.test/existing" {
		t.Fatalf("proxy route status=%d location=%q body=%s", recorder.Code, recorder.Header().Get("Location"), recorder.Body.String())
	}
	if got := recorder.Header().Get("Cloudflare-CDN-Cache-Control"); !strings.HasPrefix(got, "public, max-age=") {
		t.Fatalf("proxy route edge cache control = %q, want cacheable", got)
	}

	request = httptestRequestWithHost(http.MethodGet,
		"https://main.test"+proxyRoutePath("links.test", "/static/app.css"), "main.test")
	request.RemoteAddr = "10.0.0.4:41234"
	request.Header.Set("CF-Connecting-IP", "203.0.113.10")
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), ":root") {
		t.Fatalf("proxy route static asset status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cloudflare-CDN-Cache-Control"); !strings.HasPrefix(got, "public, max-age=") {
		t.Fatalf("proxy route static edge cache control = %q, want cacheable", got)
	}

	request = httptestRequestWithHost(http.MethodGet,
		"https://main.test"+proxyRoutePath("links.test", "/favicon.ico"), "main.test")
	request.RemoteAddr = "10.0.0.4:41234"
	request.Header.Set("CF-Connecting-IP", "203.0.113.10")
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusTemporaryRedirect || recorder.Header().Get("Location") != "/static/favicon.svg?v="+assetVersion {
		t.Fatalf("proxy route favicon status=%d location=%q", recorder.Code, recorder.Header().Get("Location"))
	}

	request = httptestRequestWithHost(http.MethodGet, "https://main.test"+proxyPath, "main.test")
	request.RemoteAddr = "198.51.100.5:41234"
	request.Header.Set("CF-Connecting-IP", "203.0.113.10")
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound || !strings.Contains(recorder.Body.String(), "页面不存在") {
		t.Fatalf("untrusted proxy route status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	request = httptestRequestWithHost(http.MethodGet,
		"https://main.test"+proxyRoutePath("links.test", "/login"), "main.test")
	request.RemoteAddr = "10.0.0.4:41234"
	request.Header.Set("CF-Connecting-IP", "203.0.113.10")
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound || !strings.Contains(recorder.Body.String(), "返回主域名") {
		t.Fatalf("proxy route secondary 404 status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	request = httptestRequestWithHost(http.MethodGet,
		"https://main.test"+proxyRoutePath("links.test", "/register"), "main.test")
	request.RemoteAddr = "10.0.0.4:41234"
	request.Header.Set("CF-Connecting-IP", "203.0.113.10")
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound || strings.Contains(recorder.Body.String(), "创建账号") {
		t.Fatalf("proxy route secondary register status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	request = httptestRequestWithHost(http.MethodGet, "https://links.test/login", "links.test")
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound || !strings.Contains(recorder.Body.String(), `href="https://main.test"`) ||
		!strings.Contains(recorder.Body.String(), "返回主域名") ||
		!strings.Contains(recorder.Body.String(), `class="brand-mark-image"`) {
		t.Fatalf("secondary host 404 status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	request = httptestRequestWithHost(http.MethodGet, "https://links.test/register", "links.test")
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound || strings.Contains(recorder.Body.String(), "创建账号") {
		t.Fatalf("secondary host register status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	request = httptestRequestWithHost(http.MethodGet, "https://links.test/api/links", "links.test")
	request.Header.Set("Cookie", adminCookie)
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("secondary host API status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	request = httptestRequestWithHost(http.MethodGet, "https://main.test/login", "main.test")
	recorder = httptestRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("primary host login status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	persisted, err := store.GetLink(context.Background(), link.Code)
	if err != nil || persisted.DomainID != linksDomainID || persisted.DomainBaseURL != "https://links.test" {
		t.Fatalf("primary switch changed existing link: (%+v, %v)", persisted, err)
	}
}

type purgeCall struct {
	zoneID string
	urls   []string
}

type blockingCachePurger struct {
	calls    chan purgeCall
	release  chan struct{}
	finished chan struct{}
}

func (p *blockingCachePurger) Purge(ctx context.Context, zoneID string, urls ...string) error {
	p.calls <- purgeCall{zoneID: zoneID, urls: append([]string(nil), urls...)}
	defer close(p.finished)
	select {
	case <-p.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestDeleteDomainReturnsBeforeBackgroundCachePurge(t *testing.T) {
	store := openV2TestStore(t)
	ctx := context.Background()
	admin, _, err := store.Bootstrap(ctx, BootstrapInput{
		Username: "admin", PasswordHash: "admin-hash", BaseURL: "https://legacy.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://purge.test", AccessScope: "users", Enabled: true, CloudflareZoneID: "purge-zone",
	})
	if err != nil {
		t.Fatal(err)
	}
	link, err := store.CreateLinkForActor(ctx, admin.Actor(), domain.ID,
		"https://target.test/purge", true, nil, storeTestSecret)
	if err != nil {
		t.Fatal(err)
	}
	purger := &blockingCachePurger{
		calls:    make(chan purgeCall, 1),
		release:  make(chan struct{}),
		finished: make(chan struct{}),
	}
	released := false
	defer func() {
		if !released {
			close(purger.release)
		}
	}()
	s := &server{
		store:     store,
		limiter:   newRateLimiter(),
		clientIPs: newClientIPResolver(nil),
		purger:    purger,
		logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		settings:  defaultRuntimeSettings(),
	}
	request := httptest.NewRequest(http.MethodDelete, "/api/admin/domains/"+intString(domain.ID), nil)
	request.SetPathValue("id", intString(domain.ID))
	recorder := httptest.NewRecorder()
	handlerDone := make(chan struct{})
	go func() {
		s.deleteDomain(recorder, request)
		close(handlerDone)
	}()

	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		close(purger.release)
		released = true
		t.Fatal("domain deletion waited for cache purge")
	}
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d, want %d", recorder.Code, http.StatusNoContent)
	}
	deletedDomain, err := store.GetDomain(ctx, domain.ID)
	if err != nil || deletedDomain.DeletedAt == nil {
		t.Fatalf("domain was not soft-deleted before response: (%+v, %v)", deletedDomain, err)
	}

	var call purgeCall
	select {
	case call = <-purger.calls:
	case <-time.After(time.Second):
		t.Fatal("background cache purge did not start")
	}
	if call.zoneID != "purge-zone" || len(call.urls) != 1 || call.urls[0] != domain.BaseURL+"/"+link.Code {
		t.Fatalf("purge call = %+v", call)
	}
	close(purger.release)
	released = true
	select {
	case <-purger.finished:
	case <-time.After(time.Second):
		t.Fatal("background cache purge did not finish")
	}
}

func loginCookie(t *testing.T, handler http.Handler, username, password string) string {
	t.Helper()
	form := url.Values{"username": {username}, "password": {password}}
	response := perform(t, handler, http.MethodPost, "/login", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", "")
	defer response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("login %s status=%d body=%s", username, response.StatusCode, body)
	}
	cookies := response.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login %s cookies=%d", username, len(cookies))
	}
	return cookies[0].Name + "=" + cookies[0].Value
}

func createDomainForTest(t *testing.T, handler http.Handler, cookie, body string) int64 {
	t.Helper()
	response := perform(t, handler, http.MethodPost, "/api/admin/domains", strings.NewReader(body), "application/json", cookie)
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		data, _ := io.ReadAll(response.Body)
		t.Fatalf("create domain status=%d body=%s", response.StatusCode, data)
	}
	var domain Domain
	if err := json.NewDecoder(response.Body).Decode(&domain); err != nil {
		t.Fatal(err)
	}
	return domain.ID
}

func intString(value int64) string {
	return strconv.FormatInt(value, 10)
}

// Small wrappers keep the test readable while avoiding a second request
// helper with subtly different cookie behavior.
func httptestRequestWithHost(method, target, host string) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	request.Host = host
	return request
}

func httptestRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }
