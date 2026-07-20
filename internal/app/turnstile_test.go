package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestTurnstileVerifierSuccess(t *testing.T) {
	requests := make(chan url.Values, 1)
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			return testHTTPResponse(http.StatusBadRequest, "invalid request"), nil
		}
		if err := r.ParseForm(); err != nil {
			return testHTTPResponse(http.StatusBadRequest, err.Error()), nil
		}
		requests <- r.PostForm
		body, _ := json.Marshal(turnstileResponse{Success: true, Hostname: "LOGIN.EXAMPLE.TEST.", Action: "register"})
		return testHTTPResponse(http.StatusOK, string(body)), nil
	})}
	verifier, err := newTurnstileVerifier("test-secret", fixedTurnstileHostname("login.example.test"), client, "http://turnstile.test/verify")
	if err != nil {
		t.Fatalf("newTurnstileVerifier: %v", err)
	}
	if err := verifier.Verify(context.Background(), "challenge-token", "198.51.100.8", "register"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	form := <-requests
	if form.Get("secret") != "test-secret" || form.Get("response") != "challenge-token" || form.Get("remoteip") != "198.51.100.8" {
		t.Fatalf("siteverify form = %v", form)
	}
}

func TestTurnstileVerifierRejectsInvalidChallenge(t *testing.T) {
	tests := []struct {
		name           string
		response       turnstileResponse
		expectedAction string
	}{
		{
			name:           "Cloudflare rejection",
			response:       turnstileResponse{Success: false, ErrorCodes: []string{"timeout-or-duplicate"}},
			expectedAction: "register",
		},
		{
			name:           "action mismatch",
			response:       turnstileResponse{Success: true, Hostname: "login.example.test", Action: "create_link"},
			expectedAction: "register",
		},
		{
			name:           "hostname mismatch",
			response:       turnstileResponse{Success: true, Hostname: "other.example.test", Action: "register"},
			expectedAction: "register",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body, _ := json.Marshal(test.response)
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return testHTTPResponse(http.StatusOK, string(body)), nil
			})}
			verifier, err := newTurnstileVerifier("test-secret", fixedTurnstileHostname("login.example.test"), client, "http://turnstile.test/verify")
			if err != nil {
				t.Fatal(err)
			}
			err = verifier.Verify(context.Background(), "challenge-token", "", test.expectedAction)
			if !errors.Is(err, errChallengeInvalid) {
				t.Fatalf("Verify error = %v, want errChallengeInvalid", err)
			}
		})
	}
}

func TestTurnstileVerifierFailsClosedOnServiceErrors(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		closeFirst bool
	}{
		{name: "HTTP error", status: http.StatusBadGateway, body: `{}`},
		{name: "invalid JSON", status: http.StatusOK, body: `{`},
		{name: "network error", status: http.StatusOK, body: `{}`, closeFirst: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var client *http.Client
			if test.closeFirst {
				client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, errors.New("connection refused")
				})}
			} else {
				client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return testHTTPResponse(test.status, test.body), nil
				})}
			}
			verifier, err := newTurnstileVerifier("test-secret", fixedTurnstileHostname("login.example.test"), client, "http://turnstile.test/verify")
			if err != nil {
				t.Fatal(err)
			}
			err = verifier.Verify(context.Background(), "challenge-token", "", "register")
			if !errors.Is(err, errChallengeUnavailable) {
				t.Fatalf("Verify error = %v, want errChallengeUnavailable", err)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func testHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

func TestChallengeVerifierNoopWhenUnconfigured(t *testing.T) {
	verifier, err := newChallengeVerifier(Config{}, nil)
	if err != nil {
		t.Fatalf("newChallengeVerifier: %v", err)
	}
	if err := verifier.Verify(context.Background(), "", "", ""); err != nil {
		t.Fatalf("noop Verify: %v", err)
	}
}

func TestChallengeVerifierRequiresConfiguredKeys(t *testing.T) {
	if _, err := newChallengeVerifier(Config{TurnstileRequired: true}, nil); err == nil {
		t.Fatal("newChallengeVerifier accepted missing required keys")
	}
}

func TestTurnstileVerifierValidatesInputs(t *testing.T) {
	if _, err := newTurnstileVerifier("secret", nil, http.DefaultClient, defaultTurnstileEndpoint); err == nil {
		t.Fatal("constructor accepted a missing hostname policy")
	}
	verifier, err := newTurnstileVerifier("secret", fixedTurnstileHostname("login.example.test"), http.DefaultClient, defaultTurnstileEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"", strings.Repeat("x", maximumTurnstileTokenLen+1)} {
		if err := verifier.Verify(context.Background(), token, "", "register"); !errors.Is(err, errChallengeInvalid) {
			t.Errorf("Verify token length %d error = %v", len(token), err)
		}
	}
	if err := verifier.Verify(context.Background(), "token", "not-an-ip", "register"); !errors.Is(err, errChallengeInvalid) {
		t.Errorf("Verify invalid IP error = %v", err)
	}
}

func TestTurnstileVerifierFollowsPrimaryDomain(t *testing.T) {
	store := testStore(t)
	responseHostname := "setup.example.test"
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		body, _ := json.Marshal(turnstileResponse{
			Success: true, Hostname: responseHostname, Action: "register",
		})
		return testHTTPResponse(http.StatusOK, string(body)), nil
	})}
	verifier, err := newTurnstileVerifier(
		"test-secret",
		primaryDomainTurnstileHostname(store),
		client,
		"http://turnstile.test/verify",
	)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := verifier.Verify(ctx, "challenge-token", "", "register"); err != nil {
		t.Fatalf("Verify without a primary domain: %v", err)
	}
	if _, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://main.example.test", AccessScope: "users", Enabled: true, IsPrimary: true,
	}); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}

	if err := verifier.Verify(ctx, "challenge-token", "", "register"); !errors.Is(err, errChallengeInvalid) {
		t.Fatalf("Verify on a non-primary hostname error = %v, want errChallengeInvalid", err)
	}
	responseHostname = "MAIN.EXAMPLE.TEST."
	if err := verifier.Verify(ctx, "challenge-token", "", "register"); err != nil {
		t.Fatalf("Verify on the primary hostname: %v", err)
	}

	if _, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://new-main.example.test:8443", AccessScope: "users", Enabled: true, IsPrimary: true,
	}); err != nil {
		t.Fatalf("switch primary domain: %v", err)
	}
	responseHostname = "new-main.example.test"
	if err := verifier.Verify(ctx, "challenge-token", "", "register"); err != nil {
		t.Fatalf("Verify after switching the primary domain: %v", err)
	}
}

func fixedTurnstileHostname(hostname string) turnstileHostnamePolicy {
	return func(context.Context) (string, bool, error) {
		return normalizeHostname(hostname), true, nil
	}
}
