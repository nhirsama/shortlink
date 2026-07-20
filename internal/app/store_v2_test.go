package app

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const storeTestSecret = "abcdefghijklmnopqrstuvwxyz123456"

func TestStoreMigratesV1AndReopens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		CREATE TABLE links (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			code TEXT UNIQUE,
			target_url TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);
		CREATE INDEX idx_links_created_at ON links(created_at DESC);
		INSERT INTO links (id, code, target_url, enabled, created_at, updated_at)
		VALUES (42, 'AbCd1234', 'https://example.test/legacy', 0, 1700000000, 1700000123);
	`); err != nil {
		db.Close()
		t.Fatalf("create legacy database: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenStore(path)
	if err != nil {
		t.Fatalf("OpenStore legacy database: %v", err)
	}
	link, err := store.GetLink(context.Background(), "AbCd1234")
	if err != nil {
		store.Close()
		t.Fatalf("GetLink after migration: %v", err)
	}
	if link.ID != 42 || link.OwnerUserID != bootstrapAdminID || link.DomainID != bootstrapDomainID {
		store.Close()
		t.Fatalf("legacy identity was not preserved: %+v", link)
	}
	if link.TargetURL != "https://example.test/legacy" || link.Enabled {
		store.Close()
		t.Fatalf("legacy values were not preserved: %+v", link)
	}
	if link.CreatedAt.Unix() != 1700000000 || link.UpdatedAt.Unix() != 1700000123 || link.ExpiresAt != nil {
		store.Close()
		t.Fatalf("legacy timestamps changed: %+v", link)
	}

	created, err := store.CreateLink(context.Background(), "https://example.test/new", storeTestSecret)
	if err != nil {
		store.Close()
		t.Fatalf("CreateLink after migration: %v", err)
	}
	if created.ID <= link.ID {
		store.Close()
		t.Fatalf("new link ID = %d, want > %d", created.ID, link.ID)
	}
	var migrationCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&migrationCount); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if migrationCount != 5 {
		store.Close()
		t.Fatalf("migration count = %d, want 5", migrationCount)
	}
	rows, err := store.db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if rows.Next() {
		rows.Close()
		store.Close()
		t.Fatal("foreign_key_check reported a violation")
	}
	rows.Close()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenStore(path)
	if err != nil {
		t.Fatalf("second OpenStore: %v", err)
	}
	defer reopened.Close()
	if _, err := reopened.GetLink(context.Background(), "AbCd1234"); err != nil {
		t.Fatalf("legacy link after reopen: %v", err)
	}
}

func TestMigrationChecksumMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checksum.db")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE schema_migrations SET checksum = 'changed' WHERE name = '001_init.sql'`); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenStore(path)
	if store != nil {
		store.Close()
	}
	if !errors.Is(err, ErrMigrationChecksum) {
		t.Fatalf("OpenStore error = %v, want ErrMigrationChecksum", err)
	}
}

func TestFailedMigrationRollsBack(t *testing.T) {
	store := openV2TestStore(t)
	err := store.applyMigration(context.Background(), "999_broken.sql", []byte(`
		CREATE TABLE migration_should_rollback (id INTEGER PRIMARY KEY);
		THIS IS NOT SQL;
	`))
	if err == nil {
		t.Fatal("broken migration succeeded")
	}
	var count int
	if err := store.db.QueryRow(`
		SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = 'migration_should_rollback'
	`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("failed migration left its table behind")
	}
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE name = '999_broken.sql'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("failed migration was recorded")
	}
}

func TestPrimaryDomainSwitchPreservesExistingLinks(t *testing.T) {
	store := openV2TestStore(t)
	ctx := context.Background()
	admin, _, err := store.Bootstrap(ctx, BootstrapInput{
		Username: "admin", PasswordHash: "admin-hash", BaseURL: "https://legacy.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://one.test", AccessScope: "users", Enabled: true, IsPrimary: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://two.test", AccessScope: "users", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	link, err := store.CreateLinkForActor(ctx, admin.Actor(), first.ID,
		"https://target.test/unchanged", true, nil, storeTestSecret)
	if err != nil {
		t.Fatal(err)
	}

	second, err = store.UpdateDomain(ctx, second.ID, DomainInput{
		BaseURL: second.BaseURL, AccessScope: second.AccessScope, Enabled: true, IsPrimary: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := store.GetPrimaryDomain(ctx)
	if err != nil || primary.ID != second.ID {
		t.Fatalf("primary domain = (%+v, %v), want domain %d", primary, err, second.ID)
	}
	first, err = store.GetDomain(ctx, first.ID)
	if err != nil || first.IsPrimary {
		t.Fatalf("previous primary = (%+v, %v)", first, err)
	}
	persisted, err := store.GetLink(ctx, link.Code)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.DomainID != first.ID || persisted.DomainBaseURL != "https://one.test" {
		t.Fatalf("switching primary changed link domain: %+v", persisted)
	}

	if err := store.DeleteDomain(ctx, second.ID); err != nil {
		t.Fatal(err)
	}
	primary, err = store.GetPrimaryDomain(ctx)
	if err != nil || primary.ID != bootstrapDomainID {
		t.Fatalf("replacement primary = (%+v, %v), want oldest enabled domain %d", primary, err, bootstrapDomainID)
	}
	if _, err := store.UpdateDomain(ctx, primary.ID, DomainInput{
		BaseURL: primary.BaseURL, AccessScope: primary.AccessScope, Enabled: false,
	}); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("disable primary error = %v, want ErrInvalidDomain", err)
	}
}

func TestBootstrapUsersAndPermissions(t *testing.T) {
	store := openV2TestStore(t)
	ctx := context.Background()
	admin, domain, err := store.Bootstrap(ctx, BootstrapInput{
		Username: "Admin", PasswordHash: "admin-hash", BaseURL: "https://Short.Example.test:443/",
	})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if admin.ID != bootstrapAdminID || admin.Role != "admin" || !admin.Enabled {
		t.Fatalf("unexpected admin: %+v", admin)
	}
	adminActor := admin.Actor()
	for _, permission := range []string{
		PermissionLinksCreate, PermissionLinksManageOwn, PermissionLinksPermanent,
		PermissionLinksManageAll, PermissionDomainsManage, PermissionDomainsUseRestricted,
		PermissionSettingsManage, PermissionUsersManage,
	} {
		if !adminActor.HasPermission(permission) {
			t.Fatalf("admin is missing permission %q", permission)
		}
	}
	if domain.BaseURL != "https://short.example.test" || domain.HostKey != "short.example.test" || !domain.Enabled {
		t.Fatalf("unexpected bootstrap domain: %+v", domain)
	}

	adminAgain, domainAgain, err := store.Bootstrap(ctx, BootstrapInput{
		Username: "Replacement", PasswordHash: "replacement-hash", BaseURL: "https://replacement.test",
	})
	if err != nil {
		t.Fatalf("second Bootstrap: %v", err)
	}
	if adminAgain.Username != admin.Username || adminAgain.PasswordHash != admin.PasswordHash || domainAgain.BaseURL != domain.BaseURL {
		t.Fatalf("bootstrap overwrote initialized rows: user=%+v domain=%+v", adminAgain, domainAgain)
	}

	user, err := store.CreateUser(ctx, "Alice", "", "alice-hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if user.Role != "user" || !user.Enabled || !user.Actor().HasPermission(PermissionLinksCreate) ||
		!user.Actor().HasPermission(PermissionLinksManageOwn) || user.Actor().HasPermission(PermissionLinksPermanent) {
		t.Fatalf("unexpected user permissions: %+v", user)
	}
	byName, err := store.GetUserByUsernameKey(ctx, "ALICE")
	if err != nil || byName.ID != user.ID {
		t.Fatalf("GetUserByUsernameKey = (%+v, %v)", byName, err)
	}
	if _, err := store.CreateUser(ctx, "alice", "ALICE", "duplicate"); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate user error = %v, want ErrUserExists", err)
	}

	result, err := store.db.Exec(`INSERT INTO roles (name, created_at, updated_at) VALUES ('reviewer', unixepoch(), unixepoch())`)
	if err != nil {
		t.Fatal(err)
	}
	reviewerRoleID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`
		INSERT INTO role_permissions (role_id, permission_id)
		SELECT ?, id FROM permissions WHERE key = ?`, reviewerRoleID, PermissionLinksCreate); err != nil {
		t.Fatal(err)
	}
	reviewer, err := store.CreateUserWithRole(ctx, "Reviewer", "reviewer", "reviewer-hash", reviewerRoleID)
	if err != nil || reviewer.Role != "reviewer" || !reviewer.Actor().HasPermission(PermissionLinksCreate) {
		t.Fatalf("CreateUserWithRole = (%+v, %v)", reviewer, err)
	}
	previousVersion := user.SessionVersion
	user, err = store.UpdateUserRole(ctx, user.ID, reviewerRoleID)
	if err != nil || user.Role != "reviewer" || user.SessionVersion != previousVersion+1 {
		t.Fatalf("UpdateUserRole = (%+v, %v)", user, err)
	}
}

func TestDomainAndActorScopedLinkLifecycle(t *testing.T) {
	store := openV2TestStore(t)
	ctx := context.Background()
	admin, bootstrapDomain, err := store.Bootstrap(ctx, BootstrapInput{
		Username: "admin", PasswordHash: "admin-hash", BaseURL: "https://legacy.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	publicDomain, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://public.test", AccessScope: "users", Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateDomain public: %v", err)
	}
	if bootstrapDomain.AccessScope != "users" {
		t.Fatalf("bootstrap domain scope = %q, want users", bootstrapDomain.AccessScope)
	}
	userA, err := store.CreateUser(ctx, "user-a", "user-a", "hash-a")
	if err != nil {
		t.Fatal(err)
	}
	userB, err := store.CreateUser(ctx, "user-b", "user-b", "hash-b")
	if err != nil {
		t.Fatal(err)
	}
	adminActor, userAActor, userBActor := admin.Actor(), userA.Actor(), userB.Actor()

	restricted, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://restricted.test", AccessScope: "admins", Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateDomain restricted: %v", err)
	}
	if restricted.RequiredPermission != PermissionDomainsUseRestricted {
		t.Fatalf("restricted permission = %q", restricted.RequiredPermission)
	}
	available, err := store.ListAvailableDomains(ctx, userAActor)
	if err != nil {
		t.Fatal(err)
	}
	if len(available) != 2 {
		t.Fatalf("user available domains = %+v", available)
	}
	available, err = store.ListAvailableDomains(ctx, adminActor)
	if err != nil || len(available) != 3 {
		t.Fatalf("admin available domains = (%+v, %v)", available, err)
	}
	if _, err := store.db.Exec(`INSERT INTO permissions (key, description) VALUES ('domains.partner', 'Partner domain')`); err != nil {
		t.Fatal(err)
	}
	partnerDomain, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://partner.test", AccessScope: "admins", RequiredPermission: "domains.partner", Enabled: true,
	})
	if err != nil || partnerDomain.RequiredPermission != "domains.partner" {
		t.Fatalf("custom permission domain = (%+v, %v)", partnerDomain, err)
	}
	available, err = store.ListAvailableDomains(ctx, userAActor)
	if err != nil || len(available) != 2 {
		t.Fatalf("ordinary actor saw custom domain: (%+v, %v)", available, err)
	}
	partnerActor := userAActor
	partnerActor.Permissions = maps.Clone(userAActor.Permissions)
	partnerActor.Permissions["domains.partner"] = true
	available, err = store.ListAvailableDomains(ctx, partnerActor)
	if err != nil || len(available) != 3 {
		t.Fatalf("custom actor domains = (%+v, %v)", available, err)
	}
	if _, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://unknown-permission.test", AccessScope: "admins", RequiredPermission: "domains.missing", Enabled: true,
	}); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("unknown domain permission error = %v, want ErrInvalidDomain", err)
	}

	expiresAt := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	link, err := store.CreateLinkForActor(ctx, userAActor, publicDomain.ID,
		"https://target.test/a", true, &expiresAt, storeTestSecret)
	if err != nil {
		t.Fatalf("CreateLinkForActor: %v", err)
	}
	if link.OwnerUserID != userA.ID || link.DomainID != publicDomain.ID || link.ExpiresAt == nil || !link.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("unexpected created link: %+v", link)
	}
	if _, err := store.CreateLinkForActor(ctx, userAActor, restricted.ID,
		"https://target.test/restricted", true, nil, storeTestSecret); !errors.Is(err, ErrForbidden) {
		t.Fatalf("restricted create error = %v, want ErrForbidden", err)
	}
	if _, err := store.CreateLinkForActor(ctx, adminActor, restricted.ID,
		"https://target.test/admin", true, nil, storeTestSecret); err != nil {
		t.Fatalf("admin restricted create: %v", err)
	}
	if _, err := store.GetLinkForActor(ctx, userBActor, link.Code); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-user get error = %v, want ErrNotFound", err)
	}
	listed, total, err := store.ListLinksForActor(ctx, userAActor, 100, 0)
	if err != nil || total != 1 || len(listed) != 1 || listed[0].Code != link.Code {
		t.Fatalf("scoped list = (%+v, %d, %v)", listed, total, err)
	}
	listed, total, err = store.ListLinksForActorFiltered(ctx, userAActor, 100, 0, "TARGET.TEST/A", publicDomain.ID, "enabled")
	if err != nil || total != 1 || len(listed) != 1 || listed[0].Code != link.Code {
		t.Fatalf("filtered list = (%+v, %d, %v)", listed, total, err)
	}
	listed, total, err = store.ListLinksForActorFiltered(ctx, userBActor, 100, 0, "target.test", 0, "")
	if err != nil || total != 0 || len(listed) != 0 {
		t.Fatalf("cross-user filtered list = (%+v, %d, %v)", listed, total, err)
	}
	if _, _, err := store.ListLinksForActorFiltered(ctx, userAActor, 100, 0, "", 0, "unknown"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid status error = %v, want ErrInvalidInput", err)
	}

	secondDomain, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://second.test", AccessScope: "users", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateDomain(ctx, publicDomain.ID, DomainInput{
		BaseURL: "https://changed.test", AccessScope: "users", Enabled: true,
	}); !errors.Is(err, ErrDomainInUse) {
		t.Fatalf("in-use domain update error = %v, want ErrDomainInUse", err)
	}
	if err := store.DeleteDomain(ctx, publicDomain.ID); err != nil {
		t.Fatalf("DeleteDomain with links: %v", err)
	}
	invalidLink, err := store.GetLinkForActor(ctx, userAActor, link.Code)
	if err != nil {
		t.Fatal(err)
	}
	if invalidLink.DomainValid || invalidLink.DomainInvalidReason != "domain_deleted" {
		t.Fatalf("link did not report deleted domain: %+v", invalidLink)
	}
	replacement, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://public.test", AccessScope: "users", Enabled: true,
	})
	if err != nil {
		t.Fatalf("recreate soft-deleted host: %v", err)
	}
	if replacement.ID == publicDomain.ID {
		t.Fatal("recreated domain reused deleted row")
	}
	link, err = store.UpdateLinkForActor(ctx, userAActor, link.Code,
		"https://target.test/moved", true, secondDomain.ID, &expiresAt)
	if err != nil {
		t.Fatalf("move link from deleted domain: %v", err)
	}
	if link.DomainID != secondDomain.ID || !link.DomainValid {
		t.Fatalf("moved link = %+v", link)
	}
	if _, err := store.UpdateDomain(ctx, secondDomain.ID, DomainInput{
		BaseURL: secondDomain.BaseURL, AccessScope: "users", Enabled: false,
	}); err != nil {
		t.Fatalf("disable domain: %v", err)
	}
	disabledLink, err := store.GetLinkForActor(ctx, userAActor, link.Code)
	if err != nil || disabledLink.DomainValid || disabledLink.DomainInvalidReason != "domain_disabled" {
		t.Fatalf("disabled domain link = (%+v, %v)", disabledLink, err)
	}
	if _, err := store.CreateLinkForActor(ctx, userAActor, secondDomain.ID,
		"https://target.test/disabled", true, &expiresAt, storeTestSecret); !errors.Is(err, ErrDomainUnavailable) {
		t.Fatalf("disabled domain create error = %v, want ErrDomainUnavailable", err)
	}
	if _, err := store.UpdateDomain(ctx, secondDomain.ID, DomainInput{
		BaseURL: secondDomain.BaseURL, AccessScope: "users", Enabled: true,
	}); err != nil {
		t.Fatalf("re-enable domain: %v", err)
	}
	if _, _, err := store.ResolveLinkByHostAt(ctx, "wrong.test", link.Code, expiresAt.Add(-time.Second)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong host resolve error = %v, want ErrNotFound", err)
	}
	target, enabled, err := store.ResolveLinkByHostAt(ctx, "SECOND.TEST:443", link.Code, expiresAt.Add(-time.Second))
	if err != nil || target != "https://target.test/moved" || !enabled {
		t.Fatalf("ResolveLinkByHostAt = (%q, %t, %v)", target, enabled, err)
	}
	if _, _, err := store.ResolveLinkByHostAt(ctx, "second.test", link.Code, expiresAt); !errors.Is(err, ErrLinkExpired) {
		t.Fatalf("expired resolve error = %v, want ErrLinkExpired", err)
	}
	deleted, err := store.DeleteExpiredLinks(ctx, expiresAt)
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteExpiredLinks = (%d, %v), want (1, nil)", deleted, err)
	}
	if _, err := store.GetLink(ctx, link.Code); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired link remains: %v", err)
	}
	if err := store.DeleteLinkForActor(ctx, userBActor, "missing00"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing scoped delete = %v", err)
	}
}

func TestListLinksForDomainPageAfterSoftDelete(t *testing.T) {
	store := openV2TestStore(t)
	ctx := context.Background()
	admin, _, err := store.Bootstrap(ctx, BootstrapInput{
		Username: "admin", PasswordHash: "admin-hash", BaseURL: "https://legacy.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := store.CreateDomain(ctx, DomainInput{
		BaseURL: "https://paged.test", AccessScope: "users", Enabled: true, CloudflareZoneID: "zone-paged",
	})
	if err != nil {
		t.Fatal(err)
	}
	createdIDs := make([]int64, 0, 5)
	for index := range 5 {
		link, err := store.CreateLinkForActor(ctx, admin.Actor(), domain.ID,
			"https://target.test/"+strconv.Itoa(index), true, nil, storeTestSecret)
		if err != nil {
			t.Fatalf("CreateLinkForActor %d: %v", index, err)
		}
		createdIDs = append(createdIDs, link.ID)
	}
	if err := store.DeleteDomain(ctx, domain.ID); err != nil {
		t.Fatal(err)
	}

	var listedIDs []int64
	var afterID int64
	for {
		page, err := store.ListLinksForDomainPage(ctx, domain.ID, afterID, 2)
		if err != nil {
			t.Fatalf("ListLinksForDomainPage: %v", err)
		}
		for _, link := range page {
			if link.ID <= afterID {
				t.Fatalf("page did not advance after ID %d: %+v", afterID, page)
			}
			if link.DomainBaseURL != domain.BaseURL || link.DomainCloudflareZoneID != "zone-paged" {
				t.Fatalf("soft-deleted domain metadata was lost: %+v", link)
			}
			listedIDs = append(listedIDs, link.ID)
			afterID = link.ID
		}
		if len(page) < 2 {
			break
		}
	}
	if len(listedIDs) != len(createdIDs) {
		t.Fatalf("listed IDs = %v, want %v", listedIDs, createdIDs)
	}
	for index := range createdIDs {
		if listedIDs[index] != createdIDs[index] {
			t.Fatalf("listed IDs = %v, want %v", listedIDs, createdIDs)
		}
	}
	if _, err := store.ListLinksForDomainPage(ctx, 0, 0, 10); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid domain error = %v, want ErrInvalidInput", err)
	}
}

func TestAppSettingsDefaultsAndUpdate(t *testing.T) {
	store := openV2TestStore(t)
	ctx := context.Background()
	settings, err := store.GetSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"registration_enabled":              "true",
		"rate_limit_global_per_minute":      "120",
		"rate_limit_login_per_minute":       "5",
		"rate_limit_register_per_hour":      "5",
		"rate_limit_link_create_per_minute": "10",
		"rate_limit_write_per_minute":       "30",
		"cleanup_hour":                      "0",
		"cloudflare_edge_ttl_seconds":       "300",
		"proxy_route_allowed_cidrs":         "",
		"url_safety_enabled":                "true",
		"url_safety_fail_closed":            "true",
		"url_safety_block_private_hosts":    "true",
		"url_safety_blocked_hosts":          "",
		"url_safety_google_api_key":         "",
		"url_safety_urlhaus_auth_key":       "",
		"url_safety_urlhaus_enabled":        "false",
	}
	for key, value := range want {
		if settings[key] != value {
			t.Fatalf("setting %q = %q, want %q", key, settings[key], value)
		}
	}
	updated, err := store.UpdateSetting(ctx, "registration_enabled", "false")
	if err != nil || updated.Value != "false" {
		t.Fatalf("UpdateSetting = (%+v, %v)", updated, err)
	}
	if _, err := store.UpdateSetting(ctx, "unknown", "value"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown setting update = %v, want ErrNotFound", err)
	}
	if err := store.UpdateSettings(ctx, map[string]string{
		"registration_enabled": "true",
		"unknown":              "value",
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bulk setting update = %v, want ErrNotFound", err)
	}
	registration, err := store.GetSetting(ctx, "registration_enabled")
	if err != nil || registration.Value != "false" {
		t.Fatalf("failed bulk update was not rolled back: (%+v, %v)", registration, err)
	}
}

func openV2TestStore(t *testing.T) *Store {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}
