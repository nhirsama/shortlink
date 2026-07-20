package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStatusRecorder(t *testing.T) {
	t.Parallel()

	t.Run("implicit success", func(t *testing.T) {
		recorder := &statusRecorder{ResponseWriter: httptest.NewRecorder(), status: http.StatusOK}
		if _, err := recorder.Write([]byte("ok")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if recorder.status != http.StatusOK {
			t.Fatalf("status = %d, want %d", recorder.status, http.StatusOK)
		}
	})

	t.Run("first status wins", func(t *testing.T) {
		response := httptest.NewRecorder()
		recorder := &statusRecorder{ResponseWriter: response, status: http.StatusOK}
		recorder.WriteHeader(http.StatusCreated)
		recorder.WriteHeader(http.StatusInternalServerError)
		if recorder.status != http.StatusCreated || response.Code != http.StatusCreated {
			t.Fatalf("statuses = (%d, %d), want (%d, %d)", recorder.status, response.Code, http.StatusCreated, http.StatusCreated)
		}
	})
}

func TestValidShortCode(t *testing.T) {
	t.Parallel()
	tests := map[string]bool{
		"0123Abcz": true,
		"0123-Abc": false,
		"short":    false,
		"密码密码":     false,
	}
	for code, want := range tests {
		if got := validShortCode(code); got != want {
			t.Errorf("validShortCode(%q) = %t, want %t", code, got, want)
		}
	}
}

func TestSplitProxyRoutePath(t *testing.T) {
	host, path, matched, err := splitProxyRoutePath("/_shortlink_proxy/GO.EXAMPLE.TEST/AbCd1234")
	if err != nil || !matched || host != "go.example.test" || path != "/AbCd1234" {
		t.Fatalf("split proxy route = (%q, %q, %t, %v)", host, path, matched, err)
	}
	if _, _, matched, err := splitProxyRoutePath("/AbCd1234"); matched || err != nil {
		t.Fatalf("ordinary path = (matched %t, %v)", matched, err)
	}
	if _, _, matched, err := splitProxyRoutePath("/_shortlink_proxy/missing-path"); !matched || err == nil {
		t.Fatalf("malformed proxy route = (matched %t, %v)", matched, err)
	}
}

func TestProxyCacheURLUsesPrimaryDomainCacheKey(t *testing.T) {
	s := &server{primary: &Domain{
		BaseURL: "https://main.example.test", HostKey: "main.example.test",
		CloudflareZoneID: "main-zone",
	}}
	zoneID, cacheURL := s.proxyCacheURL(Link{DomainHostKey: "go.example.test", Code: "AbCd1234"})
	if zoneID != "main-zone" || cacheURL != "https://main.example.test/_shortlink_proxy/go.example.test/AbCd1234" {
		t.Fatalf("proxy cache target = (%q, %q)", zoneID, cacheURL)
	}
	if zoneID, cacheURL := s.proxyCacheURL(Link{DomainHostKey: "main.example.test", Code: "AbCd1234"}); zoneID != "" || cacheURL != "" {
		t.Fatalf("primary-domain proxy cache target = (%q, %q)", zoneID, cacheURL)
	}
}
