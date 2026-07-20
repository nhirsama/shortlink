package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	defaultTurnstileEndpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	maximumTurnstileTokenLen = 2048
	maximumTurnstileResponse = 64 << 10
)

var (
	errChallengeInvalid     = errors.New("challenge verification failed")
	errChallengeUnavailable = errors.New("challenge verification unavailable")
)

type challengeVerifier interface {
	Verify(ctx context.Context, token, remoteIP, expectedAction string) error
}

type noopChallengeVerifier struct{}

func (noopChallengeVerifier) Verify(context.Context, string, string, string) error { return nil }

type turnstileVerifier struct {
	secret           string
	allowedHostnames map[string]struct{}
	client           *http.Client
	endpoint         string
}

type turnstileResponse struct {
	Success    bool     `json:"success"`
	Hostname   string   `json:"hostname"`
	Action     string   `json:"action"`
	ErrorCodes []string `json:"error-codes"`
}

func newChallengeVerifier(cfg Config) (challengeVerifier, error) {
	if cfg.TurnstileSecretKey == "" {
		if cfg.TurnstileRequired {
			return nil, errors.New("Turnstile keys are required")
		}
		return noopChallengeVerifier{}, nil
	}
	return newTurnstileVerifier(
		cfg.TurnstileSecretKey,
		effectiveTurnstileHostnames(cfg),
		nil,
		defaultTurnstileEndpoint,
	)
}

func newTurnstileVerifier(secret string, allowedHostnames []string, client *http.Client, endpoint string) (*turnstileVerifier, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("Turnstile secret is required")
	}
	if endpoint == "" {
		endpoint = defaultTurnstileEndpoint
	}
	parsedEndpoint, err := url.Parse(endpoint)
	if err != nil || parsedEndpoint.Scheme == "" || parsedEndpoint.Host == "" {
		return nil, errors.New("Turnstile endpoint must be an absolute URL")
	}
	allowed := make(map[string]struct{}, len(allowedHostnames))
	for _, hostname := range allowedHostnames {
		if err := validateHostname(hostname); err != nil {
			return nil, err
		}
		allowed[normalizeHostname(hostname)] = struct{}{}
	}
	if len(allowed) == 0 {
		return nil, errors.New("at least one Turnstile hostname is required")
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &turnstileVerifier{
		secret:           secret,
		allowedHostnames: allowed,
		client:           client,
		endpoint:         endpoint,
	}, nil
}

func (v *turnstileVerifier) Verify(ctx context.Context, token, remoteIP, expectedAction string) error {
	if token == "" || len(token) > maximumTurnstileTokenLen || expectedAction == "" {
		return errChallengeInvalid
	}
	if remoteIP != "" {
		address, err := netip.ParseAddr(remoteIP)
		if err != nil || !address.IsValid() {
			return fmt.Errorf("%w: invalid remote IP", errChallengeInvalid)
		}
	}

	form := url.Values{
		"secret":   {v.secret},
		"response": {token},
	}
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("%w: create request: %v", errChallengeUnavailable, err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	response, err := v.client.Do(request)
	if err != nil {
		return fmt.Errorf("%w: %v", errChallengeUnavailable, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumTurnstileResponse+1))
	if err != nil {
		return fmt.Errorf("%w: read response: %v", errChallengeUnavailable, err)
	}
	if len(body) > maximumTurnstileResponse {
		return fmt.Errorf("%w: response is too large", errChallengeUnavailable)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("%w: status %d", errChallengeUnavailable, response.StatusCode)
	}

	var result turnstileResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("%w: decode response: %v", errChallengeUnavailable, err)
	}
	if !result.Success {
		if len(result.ErrorCodes) == 0 {
			return errChallengeInvalid
		}
		return fmt.Errorf("%w: %s", errChallengeInvalid, strings.Join(result.ErrorCodes, ","))
	}
	if result.Action != expectedAction {
		return fmt.Errorf("%w: action mismatch", errChallengeInvalid)
	}
	if _, allowed := v.allowedHostnames[normalizeHostname(result.Hostname)]; !allowed {
		return fmt.Errorf("%w: hostname mismatch", errChallengeInvalid)
	}
	return nil
}
