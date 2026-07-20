package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	domainPurgePageSize = 200
	domainPurgeTimeout  = 2 * time.Minute
)

type domainListResponse struct {
	Items    []Domain `json:"items"`
	Total    int      `json:"total"`
	Page     int      `json:"page"`
	PageSize int      `json:"page_size"`
}

type domainInputJSON struct {
	BaseURL            string `json:"base_url"`
	HostKey            string `json:"host_key,omitempty"`
	AccessScope        string `json:"access_scope"`
	RequiredPermission string `json:"required_permission,omitempty"`
	Enabled            *bool  `json:"enabled,omitempty"`
	IsPrimary          bool   `json:"is_primary"`
	CloudflareZoneID   string `json:"cloudflare_zone_id,omitempty"`
}

func (s *server) listAvailableDomains(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	identity, _ := principalFromContext(r.Context())
	var domains []Domain
	var err error
	if identity.Actor.HasPermission(PermissionDomainsManage) {
		domains, _, err = s.store.ListDomains(r.Context(), false, 500, 0)
	} else {
		domains, err = s.store.ListAvailableDomains(r.Context(), identity.Actor)
	}
	if err != nil {
		s.internalAPIError(w, "list available domains", err)
		return
	}
	normalizeDomainScopes(domains)
	writeJSON(w, http.StatusOK, map[string]any{"items": domains, "total": len(domains)})
}

func (s *server) listAdminDomains(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	page := clampInt(queryInt(r, "page", 1), 1, 1_000_000)
	pageSize := clampInt(queryInt(r, "page_size", 100), 1, 200)
	includeDeleted := r.URL.Query().Get("include_deleted") == "1"
	domains, total, err := s.store.ListDomains(r.Context(), includeDeleted, pageSize, (page-1)*pageSize)
	if err != nil {
		s.internalAPIError(w, "list domains", err)
		return
	}
	normalizeDomainScopes(domains)
	writeJSON(w, http.StatusOK, domainListResponse{Items: domains, Total: total, Page: page, PageSize: pageSize})
}

func (s *server) getDomain(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	id, err := parsePathID(r, "id")
	if err != nil {
		s.handleStoreAPIError(w, "parse domain id", err)
		return
	}
	domain, err := s.store.GetDomain(r.Context(), id)
	if err != nil {
		s.handleStoreAPIError(w, "get domain", err)
		return
	}
	normalizeDomainScope(&domain)
	writeJSON(w, http.StatusOK, domain)
}

func (s *server) createDomain(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	if !s.allowWriteRate(w, r) {
		return
	}
	var input domainInputJSON
	if err := decodeJSON(w, r, &input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	domainInput, err := normalizeDomainJSON(input)
	if err != nil {
		s.writeValidationError(w, "invalid_domain", "域名格式无效")
		return
	}
	domain, err := s.store.CreateDomain(r.Context(), domainInput)
	if err != nil {
		s.handleDomainMutationError(w, "create domain", err)
		return
	}
	s.refreshPrimaryDomainAfterMutation("create domain")
	normalizeDomainScope(&domain)
	writeJSON(w, http.StatusCreated, domain)
}

func (s *server) updateDomain(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	if !s.allowWriteRate(w, r) {
		return
	}
	id, err := parsePathID(r, "id")
	if err != nil {
		s.handleStoreAPIError(w, "parse domain id", err)
		return
	}
	var input domainInputJSON
	if err := decodeJSON(w, r, &input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	domainInput, err := normalizeDomainJSON(input)
	if err != nil {
		s.writeValidationError(w, "invalid_domain", "域名格式无效")
		return
	}
	domain, err := s.store.UpdateDomain(r.Context(), id, domainInput)
	if err != nil {
		s.handleDomainMutationError(w, "update domain", err)
		return
	}
	s.refreshPrimaryDomainAfterMutation("update domain")
	normalizeDomainScope(&domain)
	writeJSON(w, http.StatusOK, domain)
}

func (s *server) deleteDomain(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	if !s.allowWriteRate(w, r) {
		return
	}
	id, err := parsePathID(r, "id")
	if err != nil {
		s.handleStoreAPIError(w, "parse domain id", err)
		return
	}
	if err := s.store.DeleteDomain(r.Context(), id); err != nil {
		s.handleDomainMutationError(w, "delete domain", err)
		return
	}
	s.refreshPrimaryDomainAfterMutation("delete domain")
	w.WriteHeader(http.StatusNoContent)

	// The domain is already unavailable at this point. Start cache invalidation
	// after committing the response so a slow provider cannot consume the HTTP
	// server's write timeout. The worker uses its own bounded context rather
	// than the request context, which is canceled as soon as the handler exits.
	go s.purgeDomainLinks(id)
}

func (s *server) purgeDomainLinks(domainID int64) {
	ctx, cancel := context.WithTimeout(context.Background(), domainPurgeTimeout)
	defer cancel()

	var afterID int64
	for {
		links, err := s.store.ListLinksForDomainPage(ctx, domainID, afterID, domainPurgePageSize)
		if err != nil {
			if ctx.Err() != nil {
				s.logger.Warn("domain cache purge timed out", "domain_id", domainID, "error", ctx.Err())
			} else {
				s.logger.Warn("list domain links for cache purge", "domain_id", domainID, "error", err)
			}
			return
		}
		if len(links) == 0 {
			return
		}

		urlsByZone := make(map[string][]string)
		for _, link := range links {
			if linkURL := s.shortURL(link); linkURL != "" {
				urlsByZone[link.DomainCloudflareZoneID] = append(urlsByZone[link.DomainCloudflareZoneID], linkURL)
			}
			if zoneID, cacheURL := s.proxyCacheURL(link); cacheURL != "" {
				urlsByZone[zoneID] = append(urlsByZone[zoneID], cacheURL)
			}
			if link.ID > afterID {
				afterID = link.ID
			}
		}
		for zoneID, urls := range urlsByZone {
			if err := s.purger.Purge(ctx, zoneID, urls...); err != nil {
				if ctx.Err() != nil {
					s.logger.Warn("domain cache purge timed out", "domain_id", domainID, "error", ctx.Err())
				} else {
					s.logger.Warn("purge domain cache", "domain_id", domainID, "zone_id", zoneID, "error", err)
				}
				return
			}
		}
		if len(links) < domainPurgePageSize {
			return
		}
	}
}

func (s *server) handleDomainMutationError(w http.ResponseWriter, operation string, err error) {
	switch {
	case errors.Is(err, ErrDomainExists):
		writeAPIError(w, http.StatusConflict, "domain_exists", "该域名已经存在")
	case errors.Is(err, ErrDomainInUse):
		writeAPIError(w, http.StatusConflict, "domain_in_use", "已有链接使用该域名，不能修改地址")
	case errors.Is(err, ErrInvalidDomain):
		writeAPIError(w, http.StatusBadRequest, "invalid_domain", "域名格式无效")
	case errors.Is(err, ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "域名不存在")
	default:
		s.internalAPIError(w, operation, err)
	}
}

func normalizeDomainJSON(input domainInputJSON) (DomainInput, error) {
	scope := strings.ToLower(strings.TrimSpace(input.AccessScope))
	switch scope {
	case "public", "users", "all":
		scope = "users"
	case "admin", "admins", "admin_only":
		scope = "admins"
	default:
		return DomainInput{}, ErrInvalidDomain
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	return DomainInput{
		BaseURL:            input.BaseURL,
		HostKey:            input.HostKey,
		AccessScope:        scope,
		RequiredPermission: strings.TrimSpace(input.RequiredPermission),
		Enabled:            enabled,
		IsPrimary:          input.IsPrimary,
		CloudflareZoneID:   strings.TrimSpace(input.CloudflareZoneID),
	}, nil
}

func normalizeDomainScopes(domains []Domain) {
	for i := range domains {
		normalizeDomainScope(&domains[i])
	}
}

func normalizeDomainScope(domain *Domain) {
	if domain.AccessScope == "admins" || domain.RequiredPermission != "" {
		domain.AccessScope = "admin"
	} else {
		domain.AccessScope = "public"
	}
}

func (s *server) getSettings(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	writeJSON(w, http.StatusOK, map[string]any{"settings": runtimeSettingsJSON(s.runtimeSettings())})
}

func (s *server) updateSettings(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	if !s.allowWriteRate(w, r) {
		return
	}
	var raw map[string]json.RawMessage
	if err := decodeJSON(w, r, &raw); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	allowed := map[string]bool{
		settingRegistrationEnabled: true, settingGlobalRatePerMinute: true,
		settingLoginRatePerMinute: true, settingRegisterRatePerHour: true,
		settingLinkCreateRatePerMinute: true, settingWriteRatePerMinute: true,
		settingCleanupHour:              true,
		settingCloudflareEdgeTTLSeconds: true,
		settingProxyRouteAllowedCIDRs:   true,
		settingURLSafetyEnabled:         true,
		settingURLSafetyFailClosed:      true,
		settingURLSafetyBlockPrivate:    true,
		settingURLSafetyBlockedHosts:    true,
		settingURLSafetyGoogleAPIKey:    true,
		settingURLSafetyURLHausEnabled:  true,
		settingURLSafetyURLHausAuthKey:  true,
	}
	values := make(map[string]string, len(raw))
	for key, value := range raw {
		if !allowed[key] {
			writeAPIError(w, http.StatusBadRequest, "invalid_setting", "包含不支持的设置项")
			return
		}
		if booleanSetting(key) {
			var parsed bool
			if err := json.Unmarshal(value, &parsed); err != nil {
				writeAPIError(w, http.StatusBadRequest, "invalid_setting", "开关设置无效")
				return
			}
			values[key] = strconv.FormatBool(parsed)
			continue
		}
		if stringSetting(key) {
			var parsed string
			if err := json.Unmarshal(value, &parsed); err != nil {
				writeAPIError(w, http.StatusBadRequest, "invalid_setting", "文本设置无效")
				return
			}
			switch key {
			case settingProxyRouteAllowedCIDRs:
				normalized, _, err := normalizeProxyRouteAllowedCIDRs(parsed)
				if err != nil {
					writeAPIError(w, http.StatusBadRequest, "invalid_setting", "可信代理 IP 或 CIDR 格式无效")
					return
				}
				values[key] = normalized
			case settingURLSafetyBlockedHosts:
				normalized, _, err := normalizeURLSafetyBlockedHosts(parsed)
				if err != nil {
					writeAPIError(w, http.StatusBadRequest, "invalid_setting", "阻止域名列表格式无效")
					return
				}
				values[key] = normalized
			case settingURLSafetyGoogleAPIKey:
				normalized, err := normalizeGoogleSafeBrowsingAPIKey(parsed)
				if err != nil {
					writeAPIError(w, http.StatusBadRequest, "invalid_setting", "Google Safe Browsing API 密钥无效")
					return
				}
				values[key] = normalized
			case settingURLSafetyURLHausAuthKey:
				normalized, err := normalizeURLSafetySecret(parsed, "URLhaus Auth-Key")
				if err != nil {
					writeAPIError(w, http.StatusBadRequest, "invalid_setting", "URLhaus Auth-Key 无效")
					return
				}
				values[key] = normalized
			}
			continue
		}
		var parsed int
		if err := json.Unmarshal(value, &parsed); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_setting", "设置值必须是数字")
			return
		}
		values[key] = strconv.Itoa(parsed)
	}
	settings := s.runtimeSettings()
	for key, value := range values {
		if err := settings.set(key, value); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_setting", "设置值超出允许范围")
			return
		}
	}
	if err := settings.validate(); err != nil {
		if errors.Is(err, errURLHausAuthKeyRequired) {
			writeAPIError(w, http.StatusBadRequest, "invalid_setting", "启用 URLhaus 前请先配置 Auth-Key")
			return
		}
		writeAPIError(w, http.StatusBadRequest, "invalid_setting", "设置值超出允许范围")
		return
	}
	if err := s.store.UpdateSettings(r.Context(), values); err != nil {
		s.internalAPIError(w, "update settings", err)
		return
	}
	if err := s.refreshRuntimeSettings(r.Context()); err != nil {
		s.internalAPIError(w, "refresh settings", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": runtimeSettingsJSON(s.runtimeSettings())})
}

func settingJSONValue(key, value string) any {
	if key == settingURLSafetyGoogleAPIKey || key == settingURLSafetyURLHausAuthKey {
		return nil
	}
	if booleanSetting(key) {
		parsed, _ := strconv.ParseBool(value)
		return parsed
	}
	if stringSetting(key) {
		return value
	}
	if parsed, err := strconv.Atoi(value); err == nil {
		return parsed
	}
	return value
}

func runtimeSettingsJSON(settings runtimeSettings) map[string]any {
	values := settingValuesFromRuntime(settings)
	result := make(map[string]any, len(values)+1)
	for key, value := range values {
		result[key] = settingJSONValue(key, value)
	}
	result[settingURLSafetyKeyConfigured] = settings.URLSafetyGoogleAPIKey != ""
	result[settingURLSafetyURLHausKeySet] = settings.URLSafetyURLHausAuthKey != ""
	return result
}

func (s *server) allowWriteRate(w http.ResponseWriter, r *http.Request) bool {
	settings := s.runtimeSettings()
	return s.allowRate(w, r, "write-ip", settings.WriteRatePerMinute, rateLimitBurst(settings.WriteRatePerMinute))
}
