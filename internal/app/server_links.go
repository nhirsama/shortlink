package app

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maximumLinkExpirationDays = 365

type linkListResponse struct {
	Items    []linkResponse `json:"items"`
	Total    int            `json:"total"`
	Page     int            `json:"page"`
	PageSize int            `json:"page_size"`
}

type linkInput struct {
	TargetURL      string `json:"target_url"`
	Enabled        *bool  `json:"enabled,omitempty"`
	DomainID       *int64 `json:"domain_id,omitempty"`
	ExpiresInDays  *int   `json:"expires_in_days,omitempty"`
	Permanent      *bool  `json:"permanent,omitempty"`
	TurnstileToken string `json:"turnstile_token,omitempty"`
}

func (s *server) listLinks(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	identity, _ := principalFromContext(r.Context())
	page := clampInt(queryInt(r, "page", 1), 1, 1_000_000)
	pageSize := clampInt(queryInt(r, "page_size", 20), 1, 100)
	domainID := int64(queryInt(r, "domain_id", 0))
	status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	links, total, err := s.listLinksFiltered(r, identity.Actor, pageSize, (page-1)*pageSize, search, domainID, status)
	if err != nil {
		s.handleStoreAPIError(w, "list links", err)
		return
	}
	items := make([]linkResponse, len(links))
	for i, link := range links {
		items[i] = s.toResponse(link)
	}
	writeJSON(w, http.StatusOK, linkListResponse{Items: items, Total: total, Page: page, PageSize: pageSize})
}

func (s *server) listLinksFiltered(r *http.Request, actor Actor, limit, offset int, search string, domainID int64, status string) ([]Link, int, error) {
	if search == "" && domainID == 0 && status == "" {
		return s.store.ListLinksForActor(r.Context(), actor, limit, offset)
	}
	return s.store.ListLinksForActorFiltered(r.Context(), actor, limit, offset, search, domainID, status)
}

func (s *server) createLink(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	identity, _ := principalFromContext(r.Context())
	settings := s.runtimeSettings()
	if !s.allowRate(w, r, "link-create-ip", settings.LinkCreateRatePerMinute, rateLimitBurst(settings.LinkCreateRatePerMinute)) ||
		!s.allowRateForUser(w, r, "link-create-user", settings.LinkCreateRatePerMinute, rateLimitBurst(settings.LinkCreateRatePerMinute), identity.User.ID) {
		return
	}
	var input linkInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	target, err := validateTargetURL(input.TargetURL)
	if err != nil {
		s.writeValidationError(w, "invalid_url", err.Error())
		return
	}
	domainID := int64(0)
	if input.DomainID != nil {
		domainID = *input.DomainID
	}
	if domainID == 0 {
		available, listErr := s.store.ListAvailableDomains(r.Context(), identity.Actor)
		if listErr != nil {
			s.internalAPIError(w, "list domains for link", listErr)
			return
		}
		if len(available) == 0 {
			writeAPIError(w, http.StatusConflict, "domain_unavailable", "请先配置一个可用域名")
			return
		}
		domainID = available[0].ID
	}
	expiresAt, err := s.expirationFromInput(input, identity.Actor, nil)
	if err != nil {
		if errors.Is(err, ErrInvalidInput) {
			writeAPIError(w, http.StatusBadRequest, "invalid_expiration", "有效期必须在 1 到 365 天之间")
			return
		}
		s.handleStoreAPIError(w, "validate expiration", err)
		return
	}
	if err := s.verifyChallenge(r, input.TurnstileToken, "create_link"); err != nil {
		writeAPIError(w, http.StatusBadRequest, "challenge_failed", "人机验证未通过，请重试")
		return
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	link, err := s.store.CreateLinkForActor(r.Context(), identity.Actor, domainID, target, enabled, expiresAt, s.cfg.ShortCodeSecret)
	if err != nil {
		s.handleStoreAPIError(w, "create link", err)
		return
	}
	writeJSON(w, http.StatusCreated, s.toResponse(link))
}

func (s *server) getLink(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	identity, _ := principalFromContext(r.Context())
	link, err := s.store.GetLinkForActor(r.Context(), identity.Actor, r.PathValue("code"))
	if err != nil {
		s.handleStoreAPIError(w, "get link", err)
		return
	}
	writeJSON(w, http.StatusOK, s.toResponse(link))
}

func (s *server) updateLink(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	identity, _ := principalFromContext(r.Context())
	code := r.PathValue("code")
	writeRate := s.runtimeSettings().WriteRatePerMinute
	if !s.allowRate(w, r, "write-ip", writeRate, rateLimitBurst(writeRate)) ||
		!s.allowRateForUser(w, r, "write-user", writeRate, rateLimitBurst(writeRate), identity.User.ID) {
		return
	}
	current, err := s.store.GetLinkForActor(r.Context(), identity.Actor, code)
	if err != nil {
		s.handleStoreAPIError(w, "get link for update", err)
		return
	}
	var input linkInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	target := current.TargetURL
	if strings.TrimSpace(input.TargetURL) != "" {
		target, err = validateTargetURL(input.TargetURL)
		if err != nil {
			s.writeValidationError(w, "invalid_url", err.Error())
			return
		}
	}
	enabled := current.Enabled
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	domainID := current.DomainID
	if input.DomainID != nil && *input.DomainID > 0 {
		domainID = *input.DomainID
	}
	expiresAt, err := s.expirationFromInput(input, identity.Actor, current.ExpiresAt)
	if err != nil {
		if errors.Is(err, ErrInvalidInput) {
			writeAPIError(w, http.StatusBadRequest, "invalid_expiration", "有效期必须在 1 到 365 天之间")
			return
		}
		s.handleStoreAPIError(w, "validate expiration", err)
		return
	}
	updated, err := s.store.UpdateLinkForActor(r.Context(), identity.Actor, code, target, enabled, domainID, expiresAt)
	if err != nil {
		s.handleStoreAPIError(w, "update link", err)
		return
	}
	oldURL := s.shortURL(current)
	newURL := s.shortURL(updated)
	if oldURL != "" {
		s.purge(r, current.DomainCloudflareZoneID, oldURL)
	}
	if newURL != "" && newURL != oldURL {
		s.purge(r, updated.DomainCloudflareZoneID, newURL)
	}
	writeJSON(w, http.StatusOK, s.toResponse(updated))
}

func (s *server) deleteLink(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	identity, _ := principalFromContext(r.Context())
	writeRate := s.runtimeSettings().WriteRatePerMinute
	if !s.allowRate(w, r, "write-ip", writeRate, rateLimitBurst(writeRate)) ||
		!s.allowRateForUser(w, r, "write-user", writeRate, rateLimitBurst(writeRate), identity.User.ID) {
		return
	}
	code := r.PathValue("code")
	current, err := s.store.GetLinkForActor(r.Context(), identity.Actor, code)
	if err != nil {
		s.handleStoreAPIError(w, "get link for delete", err)
		return
	}
	if err := s.store.DeleteLinkForActor(r.Context(), identity.Actor, code); err != nil {
		s.handleStoreAPIError(w, "delete link", err)
		return
	}
	if oldURL := s.shortURL(current); oldURL != "" {
		s.purge(r, current.DomainCloudflareZoneID, oldURL)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) linkQR(w http.ResponseWriter, r *http.Request) {
	s.noStore(w)
	identity, _ := principalFromContext(r.Context())
	qrRate := s.runtimeSettings().WriteRatePerMinute
	if !s.allowRate(w, r, "qr-ip", qrRate, rateLimitBurst(qrRate)) ||
		!s.allowRateForUser(w, r, "qr-user", qrRate, rateLimitBurst(qrRate), identity.User.ID) {
		return
	}
	link, err := s.store.GetLinkForQR(r.Context(), identity.Actor, r.PathValue("code"))
	if err != nil {
		s.handleStoreAPIError(w, "get link for qr", err)
		return
	}
	png, err := encodeStyledQR(s.shortURL(link))
	if err != nil {
		s.internalAPIError(w, "encode qr code", err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Disposition", `inline; filename="`+url.PathEscape(link.Code)+`.png"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(png)
}

func (s *server) expirationFromInput(input linkInput, actor Actor, current *time.Time) (*time.Time, error) {
	if input.Permanent != nil && *input.Permanent {
		if !actor.HasPermission(PermissionLinksPermanent) {
			return nil, ErrForbidden
		}
		return nil, nil
	}
	if input.ExpiresInDays == nil {
		if current != nil {
			return current, nil
		}
		if actor.HasPermission(PermissionLinksPermanent) {
			return nil, nil
		}
		return nil, ErrInvalidInput
	}
	days := *input.ExpiresInDays
	if days < 1 || days > maximumLinkExpirationDays {
		return nil, ErrInvalidInput
	}
	expires := time.Now().Add(time.Duration(days) * 24 * time.Hour).UTC()
	return &expires, nil
}
