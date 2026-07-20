package app

import (
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRateLimiterTokenBucket(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := newRateLimiterWithOptions(func() time.Time { return now }, time.Minute, 100)
	for attempt := 0; attempt < 2; attempt++ {
		decision, err := limiter.Allow("create", "user:1", 60, 2)
		if err != nil || !decision.Allowed {
			t.Fatalf("attempt %d = (%+v, %v), want allowed", attempt, decision, err)
		}
	}
	decision, err := limiter.Allow("create", "user:1", 60, 2)
	if err != nil || decision.Allowed || decision.RetryAfter != time.Second || decision.RetryAfterSeconds() != 1 {
		t.Fatalf("limited decision = (%+v, %v)", decision, err)
	}

	now = now.Add(500 * time.Millisecond)
	decision, err = limiter.Allow("create", "user:1", 60, 2)
	if err != nil || decision.Allowed || decision.RetryAfter != 500*time.Millisecond {
		t.Fatalf("half-refilled decision = (%+v, %v)", decision, err)
	}
	now = now.Add(500 * time.Millisecond)
	decision, err = limiter.Allow("create", "user:1", 60, 2)
	if err != nil || !decision.Allowed {
		t.Fatalf("refilled decision = (%+v, %v)", decision, err)
	}
}

func TestRateLimiterArbitraryWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := newRateLimiterWithOptions(func() time.Time { return now }, time.Hour, 100)
	for range 5 {
		decision, err := limiter.AllowWindow("register", "198.51.100.8", 5, 5, time.Hour)
		if err != nil || !decision.Allowed {
			t.Fatalf("initial request = (%+v, %v)", decision, err)
		}
	}
	decision, err := limiter.AllowWindow("register", "198.51.100.8", 5, 5, time.Hour)
	if err != nil || decision.Allowed || decision.RetryAfter != 12*time.Minute {
		t.Fatalf("hourly decision = (%+v, %v), want 12 minute retry", decision, err)
	}
	now = now.Add(12 * time.Minute)
	decision, err = limiter.AllowWindow("register", "198.51.100.8", 5, 5, time.Hour)
	if err != nil || !decision.Allowed {
		t.Fatalf("refilled hourly decision = (%+v, %v)", decision, err)
	}
}

func TestRateLimiterScopesDisableAndValidation(t *testing.T) {
	limiter := newRateLimiter()
	if _, err := limiter.Allow("login", "ip", -1, 1); err == nil {
		t.Fatal("negative rate was accepted")
	}
	if _, err := limiter.Allow("login", "ip", 0, 1); err == nil {
		t.Fatal("disabled rate with a burst was accepted")
	}
	if _, err := limiter.Allow("", "ip", 1, 1); err == nil {
		t.Fatal("empty scope was accepted")
	}

	for _, scope := range []string{"login", "register"} {
		decision, err := limiter.Allow(scope, "same-ip", 1, 1)
		if err != nil || !decision.Allowed {
			t.Fatalf("scope %q first request = (%+v, %v)", scope, decision, err)
		}
	}
	decision, err := limiter.Allow("login", "same-ip", 0, 0)
	if err != nil || !decision.Allowed {
		t.Fatalf("disabled limiter = (%+v, %v)", decision, err)
	}
	decision, err = limiter.Allow("login", "same-ip", 1, 1)
	if err != nil || !decision.Allowed {
		t.Fatalf("bucket was not cleared on disable = (%+v, %v)", decision, err)
	}
}

func TestRateLimitBurstCapsHighConfiguredRate(t *testing.T) {
	if got := rateLimitBurst(maximumRateLimit); got != maximumRateLimitBurst {
		t.Fatalf("rateLimitBurst(maximumRateLimit) = %d, want %d", got, maximumRateLimitBurst)
	}
	if got := rateLimitBurst(0); got != 0 {
		t.Fatalf("rateLimitBurst(0) = %d, want 0", got)
	}
	limiter := newRateLimiter()
	decision, err := limiter.Allow("global", "client", maximumRateLimit, rateLimitBurst(maximumRateLimit))
	if err != nil || !decision.Allowed {
		t.Fatalf("high valid rate = (%+v, %v), want allowed", decision, err)
	}
}

func TestRateLimiterEvictsIdleAndBoundsEntries(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := newRateLimiterWithOptions(func() time.Time { return now }, time.Minute, 2)
	_, _ = limiter.Allow("scope", "one", 1, 1)
	_, _ = limiter.Allow("scope", "two", 1, 1)
	_, _ = limiter.Allow("scope", "three", 1, 1)
	if len(limiter.buckets) != 2 {
		t.Fatalf("bucket count = %d, want bounded at 2", len(limiter.buckets))
	}
	now = now.Add(2 * time.Minute)
	_, _ = limiter.Allow("scope", "four", 1, 1)
	if len(limiter.buckets) != 1 {
		t.Fatalf("bucket count after idle sweep = %d, want 1", len(limiter.buckets))
	}
}

func TestRateLimiterConcurrentAccess(t *testing.T) {
	limiter := newRateLimiter()
	var allowed atomic.Int64
	var group sync.WaitGroup
	for range 100 {
		group.Add(1)
		go func() {
			defer group.Done()
			decision, err := limiter.Allow("create", "user:1", 1, 10)
			if err != nil {
				t.Errorf("Allow: %v", err)
				return
			}
			if decision.Allowed {
				allowed.Add(1)
			}
		}()
	}
	group.Wait()
	if got := allowed.Load(); got != 10 {
		t.Fatalf("allowed requests = %d, want 10", got)
	}
}

func TestClientIPResolverTrustedChain(t *testing.T) {
	resolver := newClientIPResolver([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.0/24"),
	})
	request := httptest.NewRequest("GET", "http://example.test/", nil)
	request.RemoteAddr = "10.0.0.4:41234"
	request.Header.Set("X-Forwarded-For", "198.51.100.8, 192.0.2.60")
	request.Header.Set("CF-Connecting-IP", "203.0.113.99")
	address, err := resolver.ClientIP(request)
	if err != nil {
		t.Fatalf("ClientIP: %v", err)
	}
	if want := netip.MustParseAddr("198.51.100.8"); address != want {
		t.Fatalf("ClientIP = %v, want %v", address, want)
	}
}

func TestClientIPResolverStopsAtUntrustedProxy(t *testing.T) {
	resolver := newClientIPResolver([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	request := httptest.NewRequest("GET", "http://example.test/", nil)
	request.RemoteAddr = "10.0.0.4:41234"
	request.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.9")
	address, err := resolver.ClientIP(request)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddr("203.0.113.9"); address != want {
		t.Fatalf("ClientIP = %v, want first untrusted hop %v", address, want)
	}
}

func TestClientIPResolverIgnoresUntrustedOrMalformedHeaders(t *testing.T) {
	resolver := newClientIPResolver([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	tests := []struct {
		name       string
		remoteAddr string
		forwarded  string
		cfAddress  string
		want       string
	}{
		{name: "untrusted peer", remoteAddr: "203.0.113.5:80", forwarded: "1.1.1.1", want: "203.0.113.5"},
		{name: "malformed chain", remoteAddr: "10.0.0.4:80", forwarded: "1.1.1.1, invalid", want: "10.0.0.4"},
		{name: "CF header alone", remoteAddr: "10.0.0.4:80", cfAddress: "1.1.1.1", want: "10.0.0.4"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", "http://example.test/", nil)
			request.RemoteAddr = test.remoteAddr
			if test.forwarded != "" {
				request.Header.Set("X-Forwarded-For", test.forwarded)
			}
			if test.cfAddress != "" {
				request.Header.Set("CF-Connecting-IP", test.cfAddress)
			}
			address, err := resolver.ClientIP(request)
			if err != nil {
				t.Fatal(err)
			}
			if want := netip.MustParseAddr(test.want); address != want {
				t.Fatalf("ClientIP = %v, want %v", address, want)
			}
		})
	}
}
