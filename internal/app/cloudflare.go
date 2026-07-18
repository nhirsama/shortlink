package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type cachePurger interface {
	Purge(ctx context.Context, urls ...string) error
}

type noopPurger struct{}

func (noopPurger) Purge(context.Context, ...string) error { return nil }

type cloudflarePurger struct {
	zoneID string
	token  string
	client *http.Client
}

func newCachePurger(cfg Config) cachePurger {
	if cfg.CloudflareZoneID == "" || cfg.CloudflareAPIToken == "" {
		return noopPurger{}
	}
	return &cloudflarePurger{
		zoneID: cfg.CloudflareZoneID,
		token:  cfg.CloudflareAPIToken,
		client: &http.Client{Timeout: 5 * time.Second},
	}
}

func (p *cloudflarePurger) Purge(ctx context.Context, urls ...string) error {
	if len(urls) == 0 {
		return nil
	}
	body, err := json.Marshal(map[string]any{"files": urls})
	if err != nil {
		return fmt.Errorf("encode purge request: %w", err)
	}
	endpoint := "https://api.cloudflare.com/client/v4/zones/" + p.zoneID + "/purge_cache"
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
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		responseBody, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("purge Cloudflare cache: status %d: %s", response.StatusCode, responseBody)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	return nil
}
