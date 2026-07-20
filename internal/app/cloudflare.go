package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type cachePurger interface {
	Purge(ctx context.Context, zoneID string, urls ...string) error
}

type noopPurger struct{}

func (noopPurger) Purge(context.Context, string, ...string) error { return nil }

type cloudflarePurger struct {
	token  string
	client *http.Client
}

func newCachePurger(cfg Config) cachePurger {
	if strings.TrimSpace(cfg.CloudflareAPIToken) == "" {
		return noopPurger{}
	}
	return &cloudflarePurger{
		token:  cfg.CloudflareAPIToken,
		client: &http.Client{Timeout: 5 * time.Second},
	}
}

type cloudflareEnvelope struct {
	Success bool `json:"success"`
}

func (p *cloudflarePurger) Purge(ctx context.Context, zoneID string, urls ...string) error {
	if len(urls) == 0 {
		return nil
	}
	zoneID = strings.TrimSpace(zoneID)
	if zoneID == "" {
		return nil
	}
	if strings.ContainsAny(zoneID, "/?#") {
		return errors.New("invalid Cloudflare zone ID")
	}
	// Cloudflare accepts at most 30 files per purge request. Chunking also
	// keeps domain deletion useful when many links point at the same host.
	for start := 0; start < len(urls); start += 30 {
		end := min(start+30, len(urls))
		if err := p.purgeBatch(ctx, zoneID, urls[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func (p *cloudflarePurger) purgeBatch(ctx context.Context, zoneID string, urls []string) error {
	body, err := json.Marshal(map[string]any{"files": urls})
	if err != nil {
		return fmt.Errorf("encode purge request: %w", err)
	}
	endpoint := "https://api.cloudflare.com/client/v4/zones/" + url.PathEscape(zoneID) + "/purge_cache"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create purge request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	response, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("purge Cloudflare cache: %w", err)
	}
	defer response.Body.Close()
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if readErr != nil {
		return fmt.Errorf("read Cloudflare purge response: %w", readErr)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("purge Cloudflare cache: status %d: %s", response.StatusCode, responseBody)
	}
	var envelope cloudflareEnvelope
	if err := json.Unmarshal(responseBody, &envelope); err != nil {
		return fmt.Errorf("decode Cloudflare purge response: %w", err)
	}
	if !envelope.Success {
		return errors.New("Cloudflare rejected cache purge")
	}
	return nil
}
