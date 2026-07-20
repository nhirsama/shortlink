package app

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	defaultRateLimitIdleTTL    = 15 * time.Minute
	defaultRateLimitMaxEntries = 50_000
	maximumRateLimit           = 1_000_000
	maximumRateLimitBurst      = 100_000
	maximumForwardedAddresses  = 64
)

type rateLimitDecision struct {
	Allowed    bool
	RetryAfter time.Duration
}

func (d rateLimitDecision) RetryAfterSeconds() int {
	if d.RetryAfter <= 0 {
		return 0
	}
	return max(1, int((d.RetryAfter+time.Second-1)/time.Second))
}

type rateLimitKey struct {
	scope string
	key   string
}

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
	limit      int
	burst      int
	window     time.Duration
}

type rateLimiter struct {
	mu         sync.Mutex
	buckets    map[rateLimitKey]*tokenBucket
	now        func() time.Time
	idleTTL    time.Duration
	maxEntries int
	lastSweep  time.Time
}

func newRateLimiter() *rateLimiter {
	return newRateLimiterWithOptions(time.Now, defaultRateLimitIdleTTL, defaultRateLimitMaxEntries)
}

func newRateLimiterWithOptions(now func() time.Time, idleTTL time.Duration, maxEntries int) *rateLimiter {
	if now == nil {
		now = time.Now
	}
	if idleTTL <= 0 {
		idleTTL = defaultRateLimitIdleTTL
	}
	if maxEntries <= 0 {
		maxEntries = defaultRateLimitMaxEntries
	}
	current := now()
	return &rateLimiter{
		buckets:    make(map[rateLimitKey]*tokenBucket),
		now:        now,
		idleTTL:    idleTTL,
		maxEntries: maxEntries,
		lastSweep:  current,
	}
}

func validateRateLimit(perMinute, burst int) error {
	return validateRateLimitWindow(perMinute, burst, time.Minute)
}

func validateRateLimitWindow(limit, burst int, window time.Duration) error {
	if window <= 0 {
		return errors.New("rate limit window must be positive")
	}
	if limit < 0 || limit > maximumRateLimit {
		return fmt.Errorf("rate limit must be between 0 and %d", maximumRateLimit)
	}
	if limit == 0 {
		if burst != 0 {
			return errors.New("burst must be zero when rate limiting is disabled")
		}
		return nil
	}
	if burst < 1 || burst > maximumRateLimitBurst {
		return fmt.Errorf("burst must be between 1 and %d", maximumRateLimitBurst)
	}
	return nil
}

func (l *rateLimiter) Allow(scope, key string, perMinute, burst int) (rateLimitDecision, error) {
	return l.AllowWindow(scope, key, perMinute, burst, time.Minute)
}

func (l *rateLimiter) AllowWindow(scope, key string, limit, burst int, window time.Duration) (rateLimitDecision, error) {
	if scope == "" || key == "" {
		return rateLimitDecision{}, errors.New("rate limit scope and key are required")
	}
	if err := validateRateLimitWindow(limit, burst, window); err != nil {
		return rateLimitDecision{}, err
	}
	bucketKey := rateLimitKey{scope: scope, key: key}
	if limit == 0 {
		l.mu.Lock()
		delete(l.buckets, bucketKey)
		l.mu.Unlock()
		return rateLimitDecision{Allowed: true}, nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.sweepLocked(now)
	bucket, found := l.buckets[bucketKey]
	if !found {
		if len(l.buckets) >= l.maxEntries {
			l.evictOldestLocked()
		}
		bucket = &tokenBucket{
			tokens:     float64(burst),
			lastRefill: now,
			lastSeen:   now,
			limit:      limit,
			burst:      burst,
			window:     window,
		}
		l.buckets[bucketKey] = bucket
	} else {
		refillBucket(bucket, now)
		if bucket.limit != limit || bucket.burst != burst || bucket.window != window {
			bucket.limit = limit
			bucket.burst = burst
			bucket.window = window
			bucket.tokens = min(bucket.tokens, float64(burst))
		}
		bucket.lastSeen = now
	}

	if bucket.tokens >= 1 {
		bucket.tokens--
		return rateLimitDecision{Allowed: true}, nil
	}
	waitSeconds := (1 - bucket.tokens) * bucket.window.Seconds() / float64(bucket.limit)
	retryAfter := time.Duration(math.Ceil(waitSeconds * float64(time.Second)))
	return rateLimitDecision{Allowed: false, RetryAfter: max(time.Nanosecond, retryAfter)}, nil
}

func refillBucket(bucket *tokenBucket, now time.Time) {
	if elapsed := now.Sub(bucket.lastRefill); elapsed > 0 {
		refill := elapsed.Seconds() * float64(bucket.limit) / bucket.window.Seconds()
		bucket.tokens = min(float64(bucket.burst), bucket.tokens+refill)
		bucket.lastRefill = now
	}
}

func (l *rateLimiter) sweepLocked(now time.Time) {
	sweepInterval := min(l.idleTTL/2, time.Minute)
	if now.Sub(l.lastSweep) < sweepInterval {
		return
	}
	for key, bucket := range l.buckets {
		if now.Sub(bucket.lastSeen) >= l.idleTTL {
			delete(l.buckets, key)
		}
	}
	l.lastSweep = now
}

func (l *rateLimiter) evictOldestLocked() {
	var oldestKey rateLimitKey
	var oldestTime time.Time
	found := false
	for key, bucket := range l.buckets {
		if !found || bucket.lastSeen.Before(oldestTime) {
			oldestKey = key
			oldestTime = bucket.lastSeen
			found = true
		}
	}
	if found {
		delete(l.buckets, oldestKey)
	}
}

type clientIPResolver struct {
	trustedProxyCIDRs []netip.Prefix
}

func newClientIPResolver(trustedProxyCIDRs []netip.Prefix) *clientIPResolver {
	prefixes := make([]netip.Prefix, len(trustedProxyCIDRs))
	copy(prefixes, trustedProxyCIDRs)
	return &clientIPResolver{trustedProxyCIDRs: prefixes}
}

func (r *clientIPResolver) ClientIP(request *http.Request) (netip.Addr, error) {
	peer, err := parseRequestAddress(request.RemoteAddr)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse remote address: %w", err)
	}
	if !r.isTrustedProxy(peer) {
		return peer, nil
	}

	forwarded, valid := parseForwardedFor(request.Header.Values("X-Forwarded-For"))
	if !valid || len(forwarded) == 0 {
		return peer, nil
	}
	client := peer
	for index := len(forwarded) - 1; index >= 0; index-- {
		if !r.isTrustedProxy(client) {
			break
		}
		client = forwarded[index]
	}
	return client, nil
}

func (r *clientIPResolver) isTrustedProxy(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	for _, prefix := range r.trustedProxyCIDRs {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func parseForwardedFor(headers []string) ([]netip.Addr, bool) {
	var addresses []netip.Addr
	for _, header := range headers {
		for _, rawAddress := range strings.Split(header, ",") {
			if len(addresses) >= maximumForwardedAddresses {
				return nil, false
			}
			address, err := parseRequestAddress(strings.TrimSpace(rawAddress))
			if err != nil {
				return nil, false
			}
			addresses = append(addresses, address)
		}
	}
	return addresses, true
}

func parseRequestAddress(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if address, err := netip.ParseAddr(raw); err == nil {
		return address.Unmap().WithZone(""), nil
	}
	addressPort, err := netip.ParseAddrPort(raw)
	if err != nil {
		return netip.Addr{}, err
	}
	return addressPort.Addr().Unmap().WithZone(""), nil
}
