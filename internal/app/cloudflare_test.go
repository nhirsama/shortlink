package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestCloudflarePurgerUsesRequestedZone(t *testing.T) {
	var requestPath string
	purger := &cloudflarePurger{
		token: "test-token",
		client: &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			requestPath = request.URL.EscapedPath()
			return testHTTPResponse(http.StatusOK, `{"success":true}`), nil
		})},
	}

	if err := purger.Purge(context.Background(), "domain-zone", "https://go.example.test/abc"); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if got, want := requestPath, "/client/v4/zones/domain-zone/purge_cache"; got != want {
		t.Fatalf("request path = %q, want %q", got, want)
	}
}

func TestCloudflarePurgerSkipsMissingDomainZone(t *testing.T) {
	called := false
	purger := &cloudflarePurger{
		token: "test-token",
		client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			called = true
			return testHTTPResponse(http.StatusOK, `{"success":true}`), nil
		})},
	}
	if err := purger.Purge(context.Background(), "", "https://go.example.test/abc"); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if called {
		t.Fatal("Purge called Cloudflare without a per-domain zone ID")
	}
}

func TestCloudflarePurgerChunksURLs(t *testing.T) {
	urls := make([]string, 65)
	for index := range urls {
		urls[index] = fmt.Sprintf("https://go.example.test/%02d", index)
	}

	var batches [][]string
	purger := &cloudflarePurger{
		token: "test-token",
		client: &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if got, want := request.URL.EscapedPath(), "/client/v4/zones/domain-zone/purge_cache"; got != want {
				t.Errorf("request path = %q, want %q", got, want)
			}
			if got, want := request.Header.Get("Authorization"), "Bearer test-token"; got != want {
				t.Errorf("Authorization = %q, want %q", got, want)
			}
			var payload struct {
				Files []string `json:"files"`
			}
			if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
				t.Fatalf("decode purge request: %v", err)
			}
			batches = append(batches, payload.Files)
			return testHTTPResponse(http.StatusOK, `{"success":true}`), nil
		})},
	}

	if err := purger.Purge(context.Background(), "domain-zone", urls...); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if got, want := len(batches), 3; got != want {
		t.Fatalf("batch count = %d, want %d", got, want)
	}
	for index, wantSize := range []int{30, 30, 5} {
		if got := len(batches[index]); got != wantSize {
			t.Errorf("batch %d size = %d, want %d", index, got, wantSize)
		}
	}
	var flattened []string
	for _, batch := range batches {
		flattened = append(flattened, batch...)
	}
	if got, want := strings.Join(flattened, "\n"), strings.Join(urls, "\n"); got != want {
		t.Fatal("purge batches did not preserve all URLs in order")
	}
}

func TestCloudflarePurgerRejectsUnsuccessfulEnvelope(t *testing.T) {
	purger := &cloudflarePurger{
		token: "test-token",
		client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return testHTTPResponse(http.StatusOK, `{"success":false}`), nil
		})},
	}

	err := purger.Purge(context.Background(), "domain-zone", "https://go.example.test/abc")
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("Purge error = %v, want Cloudflare rejection", err)
	}
}
