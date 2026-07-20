package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	shortCodeLength        = 8
	base62Alphabet         = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	shortCodeSpace  uint64 = 62 * 62 * 62 * 62 * 62 * 62 * 62 * 62

	bootstrapAdminID    int64 = 1
	bootstrapDomainID   int64 = 1
	defaultUserRoleID   int64 = 2
	bootstrapAdminKey         = "__bootstrap_admin__"
	bootstrapDomainHost       = "bootstrap.invalid"
)

const (
	PermissionLinksCreate          = "links.create"
	PermissionLinksManageOwn       = "links.manage_own"
	PermissionLinksPermanent       = "links.permanent"
	PermissionLinksManageAll       = "links.manage_all"
	PermissionDomainsManage        = "domains.manage"
	PermissionDomainsUseRestricted = "domains.use_restricted"
	PermissionSettingsManage       = "settings.manage"
	PermissionUsersManage          = "users.manage"
)

var (
	ErrNotFound          = errors.New("link not found")
	ErrForbidden         = errors.New("operation forbidden")
	ErrUserExists        = errors.New("username already exists")
	ErrDomainExists      = errors.New("domain already exists")
	ErrDomainInUse       = errors.New("domain is in use")
	ErrDomainUnavailable = errors.New("domain is unavailable")
	ErrLinkExpired       = errors.New("link expired")
	ErrInvalidDomain     = errors.New("invalid domain")
	ErrInvalidUser       = errors.New("invalid user")
	ErrInvalidInput      = errors.New("invalid input")
	ErrMigrationChecksum = errors.New("migration checksum mismatch")

	//go:embed migrations/*.sql
	migrations embed.FS
)

// Link is the persisted link plus the denormalized information needed by the
// management UI. DomainValid deliberately describes the current domain state,
// not whether the link itself is enabled.
type Link struct {
	ID                     int64      `json:"id"`
	Code                   string     `json:"code"`
	TargetURL              string     `json:"target_url"`
	Enabled                bool       `json:"enabled"`
	OwnerUserID            int64      `json:"owner_user_id"`
	OwnerUsername          string     `json:"owner_username,omitempty"`
	DomainID               int64      `json:"domain_id"`
	DomainBaseURL          string     `json:"domain_base_url,omitempty"`
	DomainHostKey          string     `json:"domain_host_key,omitempty"`
	DomainCloudflareZoneID string     `json:"-"`
	DomainEnabled          bool       `json:"domain_enabled"`
	DomainValid            bool       `json:"domain_valid"`
	DomainInvalidReason    string     `json:"domain_invalid_reason,omitempty"`
	ExpiresAt              *time.Time `json:"expires_at,omitempty"`
	Expired                bool       `json:"expired"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

type User struct {
	ID             int64     `json:"id"`
	Username       string    `json:"username"`
	UsernameKey    string    `json:"username_key"`
	PasswordHash   string    `json:"-"`
	RoleID         int64     `json:"role_id"`
	Role           string    `json:"role"`
	Enabled        bool      `json:"enabled"`
	SessionVersion int64     `json:"session_version"`
	Permissions    []string  `json:"permissions"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type Actor struct {
	UserID      int64
	Permissions map[string]bool
}

func (a Actor) HasPermission(permission string) bool {
	return a.Permissions != nil && a.Permissions[permission]
}

func (u User) Actor() Actor {
	permissions := make(map[string]bool, len(u.Permissions))
	for _, permission := range u.Permissions {
		permissions[permission] = true
	}
	return Actor{UserID: u.ID, Permissions: permissions}
}

type Domain struct {
	ID                 int64      `json:"id"`
	BaseURL            string     `json:"base_url"`
	HostKey            string     `json:"host_key"`
	AccessScope        string     `json:"access_scope"`
	RequiredPermission string     `json:"required_permission,omitempty"`
	Enabled            bool       `json:"enabled"`
	IsPrimary          bool       `json:"is_primary"`
	CloudflareZoneID   string     `json:"cloudflare_zone_id,omitempty"`
	LinkCount          int        `json:"link_count"`
	DeletedAt          *time.Time `json:"deleted_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

type DomainInput struct {
	BaseURL            string
	HostKey            string
	AccessScope        string
	RequiredPermission string
	Enabled            bool
	IsPrimary          bool
	CloudflareZoneID   string
}

type AppSetting struct {
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
}

type BootstrapInput struct {
	Username     string
	UsernameKey  string
	PasswordHash string
	BaseURL      string
	HostKey      string
}

type Store struct {
	db *sql.DB
}

type rowScanner interface {
	Scan(dest ...any) error
}

func OpenStore(path string) (*Store, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o750); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}

	u := &url.URL{Scheme: "file", Path: filepath.ToSlash(absPath)}
	query := u.Query()
	query.Add("_pragma", "busy_timeout(5000)")
	query.Add("_pragma", "journal_mode(WAL)")
	query.Add("_pragma", "synchronous(NORMAL)")
	query.Add("_pragma", "foreign_keys(ON)")
	u.RawQuery = query.Encode()

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(0)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	store := &Store{db: db}
	if err := store.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			name TEXT PRIMARY KEY,
			checksum TEXT NOT NULL,
			applied_at INTEGER NOT NULL
		)`); err != nil {
		return fmt.Errorf("create schema migrations table: %w", err)
	}

	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		migration, err := migrations.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}
		if err := s.applyMigration(ctx, entry.Name(), migration); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) applyMigration(ctx context.Context, name string, migration []byte) error {
	digest := sha256.Sum256(migration)
	wantChecksum := hex.EncodeToString(digest[:])
	var gotChecksum string
	err := s.db.QueryRowContext(ctx, `SELECT checksum FROM schema_migrations WHERE name = ?`, name).Scan(&gotChecksum)
	switch {
	case err == nil:
		if gotChecksum != wantChecksum {
			return fmt.Errorf("%w: %s", ErrMigrationChecksum, name)
		}
		return nil
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("check migration %s: %w", name, err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration %s: %w", name, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if _, err := tx.ExecContext(ctx, string(migration)); err != nil {
		return fmt.Errorf("run migration %s: %w", name, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (name, checksum, applied_at) VALUES (?, ?, ?)`,
		name, wantChecksum, time.Now().Unix(),
	); err != nil {
		return fmt.Errorf("record migration %s: %w", name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration %s: %w", name, err)
	}
	committed = true
	return nil
}

// Bootstrap creates the first administrator and binds the v1 public URL to
// the sentinel domain. It only changes the sentinel rows, so later restarts
// never overwrite administrator changes made through the application.
func (s *Store) Bootstrap(ctx context.Context, input BootstrapInput) (User, Domain, error) {
	if strings.TrimSpace(input.Username) == "" || input.PasswordHash == "" {
		return User{}, Domain{}, ErrInvalidUser
	}
	usernameKey := normalizeUsernameKey(input.UsernameKey)
	if usernameKey == "" {
		usernameKey = normalizeUsernameKey(input.Username)
	}
	var bootstrapDomain *DomainInput
	if strings.TrimSpace(input.BaseURL) != "" {
		domainInput, err := normalizeDomainInput(DomainInput{
			BaseURL: input.BaseURL, HostKey: input.HostKey, AccessScope: "users", Enabled: true,
		})
		if err != nil {
			return User{}, Domain{}, err
		}
		bootstrapDomain = &domainInput
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, Domain{}, fmt.Errorf("begin bootstrap: %w", err)
	}
	defer tx.Rollback()

	var currentKey string
	err = tx.QueryRowContext(ctx, `SELECT username_key FROM users WHERE id = ?`, bootstrapAdminID).Scan(&currentKey)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, Domain{}, ErrNotFound
	}
	if err != nil {
		return User{}, Domain{}, fmt.Errorf("read bootstrap user: %w", err)
	}
	if currentKey == bootstrapAdminKey {
		if _, err := tx.ExecContext(ctx, `
			UPDATE users
			SET username = ?, username_key = ?, password_hash = ?, role_id = 1,
				enabled = 1, updated_at = ?
			WHERE id = ?`,
			strings.TrimSpace(input.Username), usernameKey, input.PasswordHash, time.Now().Unix(), bootstrapAdminID,
		); err != nil {
			if isUniqueConstraint(err) {
				return User{}, Domain{}, ErrUserExists
			}
			return User{}, Domain{}, fmt.Errorf("bootstrap user: %w", err)
		}
	}

	if bootstrapDomain != nil {
		var domainHost string
		var deletedAt sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT host_key, deleted_at FROM domains WHERE id = ?`, bootstrapDomainID).Scan(&domainHost, &deletedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, Domain{}, ErrNotFound
		}
		if err != nil {
			return User{}, Domain{}, fmt.Errorf("read bootstrap domain: %w", err)
		}
		if domainHost == bootstrapDomainHost && !deletedAt.Valid {
			if _, err := tx.ExecContext(ctx, `
				UPDATE domains
				SET base_url = ?, host_key = ?, enabled = 1, updated_at = ?
				WHERE id = ?`,
				bootstrapDomain.BaseURL, bootstrapDomain.HostKey, time.Now().Unix(), bootstrapDomainID,
			); err != nil {
				if isUniqueConstraint(err) {
					return User{}, Domain{}, ErrDomainExists
				}
				return User{}, Domain{}, fmt.Errorf("bootstrap domain: %w", err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return User{}, Domain{}, fmt.Errorf("commit bootstrap: %w", err)
	}

	user, err := s.GetUser(ctx, bootstrapAdminID)
	if err != nil {
		return User{}, Domain{}, err
	}
	domain, err := s.GetDomain(ctx, bootstrapDomainID)
	if err != nil {
		return User{}, Domain{}, err
	}
	return user, domain, nil
}

func normalizeUsernameKey(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

func (s *Store) CreateUser(ctx context.Context, username, usernameKey, passwordHash string) (User, error) {
	return s.CreateUserWithRole(ctx, username, usernameKey, passwordHash, defaultUserRoleID)
}

// CreateUserWithRole is the role-aware registration primitive. Public
// registration uses the built-in user role, while future admin/user-management
// endpoints can assign any role loaded from the roles table without changing
// session or authorization code.
func (s *Store) CreateUserWithRole(ctx context.Context, username, usernameKey, passwordHash string, roleID int64) (User, error) {
	username = strings.TrimSpace(username)
	if username == "" || passwordHash == "" || roleID <= 0 {
		return User{}, ErrInvalidUser
	}
	if usernameKey = normalizeUsernameKey(usernameKey); usernameKey == "" {
		usernameKey = normalizeUsernameKey(username)
	}
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO users (username, username_key, password_hash, role_id, enabled, session_version, created_at, updated_at)
		VALUES (?, ?, ?, ?, 1, 1, ?, ?)`, username, usernameKey, passwordHash, roleID, time.Now().Unix(), time.Now().Unix())
	if err != nil {
		if isUniqueConstraint(err) {
			return User{}, ErrUserExists
		}
		return User{}, fmt.Errorf("create user: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return User{}, fmt.Errorf("read user id: %w", err)
	}
	return s.GetUser(ctx, id)
}

// UpdateUserRole changes a user's role and invalidates existing sessions. It
// is intentionally a store-level extension point until a user-management UI
// is needed.
func (s *Store) UpdateUserRole(ctx context.Context, userID, roleID int64) (User, error) {
	if userID <= 0 || roleID <= 0 {
		return User{}, ErrInvalidUser
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE users
		SET role_id = ?, session_version = session_version + 1, updated_at = ?
		WHERE id = ?`, roleID, time.Now().Unix(), userID)
	if err != nil {
		return User{}, fmt.Errorf("update user role: %w", err)
	}
	if err := requireAffected(result); err != nil {
		return User{}, err
	}
	return s.GetUser(ctx, userID)
}

func (s *Store) GetUser(ctx context.Context, id int64) (User, error) {
	return s.getUser(ctx, `WHERE u.id = ?`, id)
}

func (s *Store) GetUserByUsernameKey(ctx context.Context, usernameKey string) (User, error) {
	return s.getUser(ctx, `WHERE u.username_key = ?`, normalizeUsernameKey(usernameKey))
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (User, error) {
	return s.GetUserByUsernameKey(ctx, username)
}

const userSelect = `
	SELECT u.id, u.username, u.username_key, u.password_hash, u.role_id,
		u.enabled, u.session_version, u.created_at, u.updated_at, r.name
	FROM users u JOIN roles r ON r.id = u.role_id `

func (s *Store) getUser(ctx context.Context, predicate string, arg any) (User, error) {
	var user User
	var enabled bool
	var createdAt, updatedAt int64
	if err := s.db.QueryRowContext(ctx, userSelect+predicate,
		arg).Scan(&user.ID, &user.Username, &user.UsernameKey, &user.PasswordHash,
		&user.RoleID, &enabled, &user.SessionVersion, &createdAt, &updatedAt, &user.Role); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, fmt.Errorf("get user: %w", err)
	}
	user.Enabled = enabled
	user.CreatedAt = unixTime(createdAt)
	user.UpdatedAt = unixTime(updatedAt)
	permissions, err := s.permissionsForRole(ctx, user.RoleID)
	if err != nil {
		return User{}, err
	}
	user.Permissions = permissions
	return user, nil
}

func (s *Store) permissionsForRole(ctx context.Context, roleID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT p.key
		FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
		WHERE rp.role_id = ? ORDER BY p.key`, roleID)
	if err != nil {
		return nil, fmt.Errorf("list permissions: %w", err)
	}
	defer rows.Close()
	permissions := make([]string, 0, 8)
	for rows.Next() {
		var permission string
		if err := rows.Scan(&permission); err != nil {
			return nil, fmt.Errorf("scan permission: %w", err)
		}
		permissions = append(permissions, permission)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate permissions: %w", err)
	}
	return permissions, nil
}

func (s *Store) ActorForUser(ctx context.Context, id int64) (Actor, error) {
	user, err := s.GetUser(ctx, id)
	if err != nil {
		return Actor{}, err
	}
	if !user.Enabled {
		return Actor{}, ErrForbidden
	}
	return user.Actor(), nil
}

func normalizeDomainInput(input DomainInput) (DomainInput, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(input.BaseURL), "/")
	if baseURL == "" {
		return DomainInput{}, ErrInvalidDomain
	}
	parsed, err := url.ParseRequestURI(baseURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.RawPath != "" || (parsed.Path != "" && parsed.Path != "/") {
		return DomainInput{}, ErrInvalidDomain
	}
	parsedHost, err := normalizeHostForScheme(parsed.Host, parsed.Scheme)
	if err != nil {
		return DomainInput{}, ErrInvalidDomain
	}
	hostKey := parsedHost
	if strings.TrimSpace(input.HostKey) != "" {
		hostKey, err = normalizeHostForScheme(input.HostKey, parsed.Scheme)
		if err != nil {
			return DomainInput{}, ErrInvalidDomain
		}
	}
	if parsedHost != hostKey {
		return DomainInput{}, ErrInvalidDomain
	}
	parsed.Host = hostKey
	parsed.Path = ""
	baseURL = strings.TrimRight(parsed.String(), "/")

	scope := strings.ToLower(strings.TrimSpace(input.AccessScope))
	if scope == "" {
		scope = "users"
	}
	if scope != "users" && scope != "admins" {
		return DomainInput{}, ErrInvalidDomain
	}
	required := strings.TrimSpace(input.RequiredPermission)
	if scope == "users" {
		required = ""
	} else if required == "" {
		required = PermissionDomainsUseRestricted
	}
	return DomainInput{
		BaseURL: baseURL, HostKey: hostKey, AccessScope: scope,
		RequiredPermission: required, Enabled: input.Enabled, IsPrimary: input.IsPrimary,
		CloudflareZoneID: strings.TrimSpace(input.CloudflareZoneID),
	}, nil
}

func normalizeHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ErrInvalidDomain
	}
	if strings.Contains(raw, "/") || strings.Contains(raw, "?") || strings.Contains(raw, "#") {
		return "", ErrInvalidDomain
	}
	if host, port, err := net.SplitHostPort(raw); err == nil {
		if host == "" || port == "" {
			return "", ErrInvalidDomain
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return "", ErrInvalidDomain
		}
		host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
		if net.ParseIP(host) == nil {
			if strings.Contains(host, ":") || !validHostnamePart(host) {
				return "", ErrInvalidDomain
			}
		}
		if strings.Contains(host, ":") {
			return "[" + host + "]:" + port, nil
		}
		return host + ":" + port, nil
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = strings.Trim(raw, "[]")
	}
	if strings.Contains(raw, ":") {
		if net.ParseIP(raw) == nil {
			return "", ErrInvalidDomain
		}
		return "[" + strings.ToLower(raw) + "]", nil
	}
	raw = strings.TrimSuffix(strings.ToLower(raw), ".")
	if raw == "" || (net.ParseIP(raw) == nil && !validHostnamePart(raw)) {
		return "", ErrInvalidDomain
	}
	return raw, nil
}

func validHostnamePart(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !((character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') || character == '-') {
				return false
			}
		}
	}
	return true
}

func normalizeHostForScheme(raw, scheme string) (string, error) {
	host, err := normalizeHost(raw)
	if err != nil {
		return "", err
	}
	parsedHost, port, err := net.SplitHostPort(host)
	if err != nil {
		return host, nil
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		parsedHost = strings.Trim(parsedHost, "[]")
		if strings.Contains(parsedHost, ":") {
			return "[" + parsedHost + "]", nil
		}
		return parsedHost, nil
	}
	// Host-only redirect routing cannot distinguish these cross-scheme ports
	// from the other scheme's default port.
	if port == "80" || port == "443" {
		return "", ErrInvalidDomain
	}
	return host, nil
}

func canonicalHostKey(raw string) string {
	host, err := normalizeHost(raw)
	if err != nil {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	}
	if parsedHost, port, splitErr := net.SplitHostPort(host); splitErr == nil && (port == "80" || port == "443") {
		parsedHost = strings.Trim(parsedHost, "[]")
		if strings.Contains(parsedHost, ":") {
			return "[" + parsedHost + "]"
		}
		return parsedHost
	}
	return host
}

const domainSelect = `
	SELECT d.id, d.base_url, d.host_key, d.access_scope, d.required_permission,
		d.enabled, d.is_primary, d.cloudflare_zone_id, d.created_at, d.updated_at, d.deleted_at,
		(SELECT COUNT(*) FROM links l WHERE l.domain_id = d.id)
	FROM domains d `

func (s *Store) CreateDomain(ctx context.Context, input DomainInput) (Domain, error) {
	input, err := normalizeDomainInput(input)
	if err != nil {
		return Domain{}, err
	}
	if err := s.validateRequiredPermission(ctx, input.RequiredPermission); err != nil {
		return Domain{}, err
	}
	if input.IsPrimary && !input.Enabled {
		return Domain{}, ErrInvalidDomain
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Domain{}, fmt.Errorf("begin create domain: %w", err)
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	if input.IsPrimary {
		if _, err := tx.ExecContext(ctx, `
			UPDATE domains SET is_primary = 0, updated_at = ?
			WHERE is_primary = 1 AND deleted_at IS NULL`, now); err != nil {
			return Domain{}, fmt.Errorf("clear primary domain: %w", err)
		}
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO domains (
			base_url, host_key, access_scope, required_permission, enabled, is_primary,
			cloudflare_zone_id, created_at, updated_at
		) VALUES (?, ?, ?, NULLIF(?, ''), ?, ?, NULLIF(?, ''), ?, ?)`,
		input.BaseURL, input.HostKey, input.AccessScope, input.RequiredPermission, input.Enabled,
		input.IsPrimary, input.CloudflareZoneID, now, now)
	if err != nil {
		if isUniqueConstraint(err) {
			return Domain{}, ErrDomainExists
		}
		return Domain{}, fmt.Errorf("create domain: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return Domain{}, fmt.Errorf("read domain id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Domain{}, fmt.Errorf("commit create domain: %w", err)
	}
	return s.GetDomain(ctx, id)
}

func (s *Store) GetDomain(ctx context.Context, id int64) (Domain, error) {
	return scanDomain(s.db.QueryRowContext(ctx, domainSelect+`WHERE d.id = ?`, id))
}

func (s *Store) GetPrimaryDomain(ctx context.Context) (Domain, error) {
	return scanDomain(s.db.QueryRowContext(ctx, domainSelect+`
		WHERE d.is_primary = 1 AND d.enabled = 1 AND d.deleted_at IS NULL`))
}

func (s *Store) ListDomains(ctx context.Context, includeDeleted bool, limit, offset int) ([]Domain, int, error) {
	if limit < 1 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	where := ""
	if !includeDeleted {
		where = "WHERE d.deleted_at IS NULL"
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM domains d `+where).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count domains: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, domainSelect+where+` ORDER BY d.id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list domains: %w", err)
	}
	defer rows.Close()
	domains := make([]Domain, 0, limit)
	for rows.Next() {
		domain, err := scanDomain(rows)
		if err != nil {
			return nil, 0, err
		}
		domains = append(domains, domain)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate domains: %w", err)
	}
	return domains, total, nil
}

func (s *Store) ListAvailableDomains(ctx context.Context, actor Actor) ([]Domain, error) {
	rows, err := s.db.QueryContext(ctx, domainSelect+`WHERE d.deleted_at IS NULL AND d.enabled = 1 ORDER BY d.id`)
	if err != nil {
		return nil, fmt.Errorf("list available domains: %w", err)
	}
	defer rows.Close()
	domains := make([]Domain, 0)
	for rows.Next() {
		domain, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		required := domain.RequiredPermission
		if required == "" && domain.AccessScope == "admins" {
			required = PermissionDomainsUseRestricted
		}
		if required != "" && !actor.HasPermission(required) {
			continue
		}
		domains = append(domains, domain)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate available domains: %w", err)
	}
	return domains, nil
}

func (s *Store) UpdateDomain(ctx context.Context, id int64, input DomainInput) (Domain, error) {
	input, err := normalizeDomainInput(input)
	if err != nil {
		return Domain{}, err
	}
	if err := s.validateRequiredPermission(ctx, input.RequiredPermission); err != nil {
		return Domain{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Domain{}, fmt.Errorf("begin update domain: %w", err)
	}
	defer tx.Rollback()
	var currentBase, currentHost string
	var currentPrimary bool
	var deletedAt sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT base_url, host_key, is_primary, deleted_at FROM domains WHERE id = ?`, id).
		Scan(&currentBase, &currentHost, &currentPrimary, &deletedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Domain{}, ErrNotFound
		}
		return Domain{}, fmt.Errorf("read domain for update: %w", err)
	}
	if deletedAt.Valid {
		return Domain{}, ErrNotFound
	}
	if currentBase != input.BaseURL || currentHost != input.HostKey {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM links WHERE domain_id = ?`, id).Scan(&count); err != nil {
			return Domain{}, fmt.Errorf("count domain links: %w", err)
		}
		if count > 0 {
			return Domain{}, ErrDomainInUse
		}
	}
	isPrimary := currentPrimary || input.IsPrimary
	if isPrimary && !input.Enabled {
		return Domain{}, ErrInvalidDomain
	}
	if input.IsPrimary {
		if _, err := tx.ExecContext(ctx, `
			UPDATE domains SET is_primary = 0, updated_at = ?
			WHERE is_primary = 1 AND deleted_at IS NULL`, time.Now().Unix()); err != nil {
			return Domain{}, fmt.Errorf("clear primary domain: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE domains SET base_url = ?, host_key = ?, access_scope = ?,
			required_permission = NULLIF(?, ''), enabled = ?, is_primary = ?,
			cloudflare_zone_id = NULLIF(?, ''), updated_at = ?
		WHERE id = ? AND deleted_at IS NULL`,
		input.BaseURL, input.HostKey, input.AccessScope, input.RequiredPermission,
		input.Enabled, isPrimary, input.CloudflareZoneID, time.Now().Unix(), id); err != nil {
		if isUniqueConstraint(err) {
			return Domain{}, ErrDomainExists
		}
		return Domain{}, fmt.Errorf("update domain: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Domain{}, fmt.Errorf("commit update domain: %w", err)
	}
	return s.GetDomain(ctx, id)
}

func (s *Store) validateRequiredPermission(ctx context.Context, permission string) error {
	if permission == "" {
		return nil
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM permissions WHERE key = ?`, permission).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInvalidDomain
		}
		return fmt.Errorf("check domain permission: %w", err)
	}
	return nil
}

func (s *Store) DeleteDomain(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete domain: %w", err)
	}
	defer tx.Rollback()
	var isPrimary bool
	var deletedAt sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT is_primary, deleted_at FROM domains WHERE id = ?`, id).
		Scan(&isPrimary, &deletedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("read domain for delete: %w", err)
	}
	if deletedAt.Valid {
		return ErrNotFound
	}
	now := time.Now().Unix()
	result, err := tx.ExecContext(ctx, `
		UPDATE domains SET deleted_at = ?, enabled = 0, is_primary = 0, updated_at = ?
		WHERE id = ? AND deleted_at IS NULL`, now, now, id)
	if err != nil {
		return fmt.Errorf("delete domain: %w", err)
	}
	if err := requireAffected(result); err != nil {
		return err
	}
	if isPrimary {
		if _, err := tx.ExecContext(ctx, `
			UPDATE domains SET is_primary = 1, updated_at = ?
			WHERE id = (
				SELECT id FROM domains
				WHERE enabled = 1 AND deleted_at IS NULL
				ORDER BY id ASC LIMIT 1
			)`, now); err != nil {
			return fmt.Errorf("promote replacement primary domain: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete domain: %w", err)
	}
	return nil
}

func scanDomain(row rowScanner) (Domain, error) {
	var domain Domain
	var enabled, isPrimary bool
	var required, zone sql.NullString
	var createdAt, updatedAt int64
	var deletedAt sql.NullInt64
	if err := row.Scan(&domain.ID, &domain.BaseURL, &domain.HostKey, &domain.AccessScope,
		&required, &enabled, &isPrimary, &zone, &createdAt, &updatedAt, &deletedAt, &domain.LinkCount); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Domain{}, ErrNotFound
		}
		return Domain{}, fmt.Errorf("scan domain: %w", err)
	}
	domain.Enabled = enabled
	domain.IsPrimary = isPrimary
	if required.Valid {
		domain.RequiredPermission = required.String
	}
	if zone.Valid {
		domain.CloudflareZoneID = zone.String
	}
	domain.CreatedAt = unixTime(createdAt)
	domain.UpdatedAt = unixTime(updatedAt)
	if deletedAt.Valid {
		deleted := unixTime(deletedAt.Int64)
		domain.DeletedAt = &deleted
	}
	return domain, nil
}

const linkSelect = `
	SELECT l.id, l.code, l.target_url, l.enabled, l.owner_user_id, l.domain_id,
		l.expires_at, l.created_at, l.updated_at,
		u.username, d.base_url, d.host_key, d.cloudflare_zone_id, d.enabled, d.deleted_at
	FROM links l
	JOIN users u ON u.id = l.owner_user_id
	JOIN domains d ON d.id = l.domain_id `

type linkCreateArgs struct {
	DomainID  int64
	TargetURL string
	Enabled   bool
	ExpiresAt *time.Time
}

func (s *Store) CreateLinkForActor(ctx context.Context, actor Actor, domainID int64, targetURL string, enabled bool, expiresAt *time.Time, secret string) (Link, error) {
	return s.createLinkTx(ctx, actor, linkCreateArgs{DomainID: domainID, TargetURL: targetURL, Enabled: enabled, ExpiresAt: expiresAt}, secret, true)
}

// CreateLink is retained for callers from the first release. New callers
// should use CreateLinkForActor so ownership and domain permissions are atomic.
func (s *Store) CreateLink(ctx context.Context, targetURL, secret string) (Link, error) {
	actor := Actor{UserID: bootstrapAdminID, Permissions: allPermissions()}
	return s.createLinkTx(ctx, actor, linkCreateArgs{DomainID: bootstrapDomainID, TargetURL: targetURL, Enabled: true}, secret, false)
}

func (s *Store) createLinkTx(ctx context.Context, actor Actor, args linkCreateArgs, secret string, enforce bool) (Link, error) {
	if actor.UserID <= 0 || (enforce && !actor.HasPermission(PermissionLinksCreate)) {
		return Link{}, ErrForbidden
	}
	if enforce && args.ExpiresAt == nil && !actor.HasPermission(PermissionLinksPermanent) {
		return Link{}, ErrForbidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Link{}, fmt.Errorf("begin create link: %w", err)
	}
	defer tx.Rollback()
	if enforce {
		if err := checkDomainForActor(ctx, tx, args.DomainID, actor); err != nil {
			return Link{}, err
		}
	}
	now := time.Now().Unix()
	var expires any
	if args.ExpiresAt != nil {
		expires = args.ExpiresAt.Unix()
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO links (
			code, target_url, enabled, owner_user_id, domain_id, expires_at, created_at, updated_at
		) VALUES (NULL, ?, ?, ?, ?, ?, ?, ?)`,
		args.TargetURL, args.Enabled, actor.UserID, args.DomainID, expires, now, now)
	if err != nil {
		return Link{}, fmt.Errorf("insert link: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return Link{}, fmt.Errorf("read inserted link id: %w", err)
	}
	var link Link
	for collision := 0; collision < 16; collision++ {
		code := generateShortCode(secret, id, collision)
		if _, err := tx.ExecContext(ctx, `UPDATE links SET code = ? WHERE id = ?`, code, id); err != nil {
			if isUniqueConstraint(err) {
				continue
			}
			return Link{}, fmt.Errorf("assign short code: %w", err)
		}
		link, err = scanLink(tx.QueryRowContext(ctx, linkSelect+`WHERE l.id = ?`, id))
		if err == nil {
			break
		}
		return Link{}, fmt.Errorf("read created link: %w", err)
	}
	if link.Code == "" {
		return Link{}, errors.New("could not allocate a unique short code")
	}
	if err := tx.Commit(); err != nil {
		return Link{}, fmt.Errorf("commit create link: %w", err)
	}
	return link, nil
}

func checkDomainForActor(ctx context.Context, tx *sql.Tx, domainID int64, actor Actor) error {
	var enabled bool
	var accessScope string
	var required sql.NullString
	var deletedAt sql.NullInt64
	err := tx.QueryRowContext(ctx, `
		SELECT enabled, access_scope, required_permission, deleted_at FROM domains WHERE id = ?`, domainID).
		Scan(&enabled, &accessScope, &required, &deletedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("check domain: %w", err)
	}
	if deletedAt.Valid || !enabled {
		return ErrDomainUnavailable
	}
	requiredPermission := required.String
	if requiredPermission == "" && accessScope == "admins" {
		requiredPermission = PermissionDomainsUseRestricted
	}
	if requiredPermission != "" && !actor.HasPermission(requiredPermission) {
		return ErrForbidden
	}
	return nil
}

func (s *Store) GetLinkForActor(ctx context.Context, actor Actor, code string) (Link, error) {
	if !canManageLinks(actor) {
		return Link{}, ErrForbidden
	}
	if actor.HasPermission(PermissionLinksManageAll) {
		return scanLink(s.db.QueryRowContext(ctx, linkSelect+`WHERE l.code = ?`, code))
	}
	return scanLink(s.db.QueryRowContext(ctx, linkSelect+`WHERE l.code = ? AND l.owner_user_id = ?`, code, actor.UserID))
}

func (s *Store) GetLinkForQR(ctx context.Context, actor Actor, code string) (Link, error) {
	return s.GetLinkForActor(ctx, actor, code)
}

func (s *Store) GetLink(ctx context.Context, code string) (Link, error) {
	return scanLink(s.db.QueryRowContext(ctx, linkSelect+`WHERE l.code = ?`, code))
}

func canManageLinks(actor Actor) bool {
	return actor.UserID > 0 && (actor.HasPermission(PermissionLinksManageAll) || actor.HasPermission(PermissionLinksManageOwn))
}

func (s *Store) ListLinksForActor(ctx context.Context, actor Actor, limit, offset int) ([]Link, int, error) {
	if !canManageLinks(actor) {
		return nil, 0, ErrForbidden
	}
	if limit < 1 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	where := ""
	args := make([]any, 0, 1)
	if !actor.HasPermission(PermissionLinksManageAll) {
		where = `WHERE l.owner_user_id = ?`
		args = append(args, actor.UserID)
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM links l `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count links: %w", err)
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, linkSelect+where+` ORDER BY l.id DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list links: %w", err)
	}
	defer rows.Close()
	links := make([]Link, 0, limit)
	for rows.Next() {
		link, err := scanLink(rows)
		if err != nil {
			return nil, 0, err
		}
		links = append(links, link)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate links: %w", err)
	}
	return links, total, nil
}

func (s *Store) ListLinksForActorFiltered(ctx context.Context, actor Actor, limit, offset int, search string, domainID int64, status string) ([]Link, int, error) {
	if !canManageLinks(actor) {
		return nil, 0, ErrForbidden
	}
	if limit < 1 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	conditions := make([]string, 0, 4)
	args := make([]any, 0, 5)
	nowUnix := time.Now().Unix()
	if !actor.HasPermission(PermissionLinksManageAll) {
		conditions = append(conditions, `l.owner_user_id = ?`)
		args = append(args, actor.UserID)
	}
	if search = strings.TrimSpace(search); search != "" {
		conditions = append(conditions, `
			instr(lower(l.code || ' ' || l.target_url || ' ' || u.username || ' ' || d.base_url), lower(?)) > 0`)
		args = append(args, search)
	}
	if domainID > 0 {
		conditions = append(conditions, `l.domain_id = ?`)
		args = append(args, domainID)
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "":
	case "enabled":
		conditions = append(conditions, `l.enabled = 1 AND (l.expires_at IS NULL OR l.expires_at > ?)`)
		args = append(args, nowUnix)
	case "disabled":
		conditions = append(conditions, `l.enabled = 0`)
	case "expired":
		conditions = append(conditions, `l.expires_at IS NOT NULL AND l.expires_at <= ?`)
		args = append(args, nowUnix)
	default:
		return nil, 0, ErrInvalidInput
	}
	where := ""
	if len(conditions) > 0 {
		where = " WHERE " + strings.Join(conditions, " AND ")
	}
	from := ` FROM links l JOIN users u ON u.id = l.owner_user_id JOIN domains d ON d.id = l.domain_id `
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+from+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count filtered links: %w", err)
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, linkSelect+where+` ORDER BY l.id DESC LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list filtered links: %w", err)
	}
	defer rows.Close()
	links := make([]Link, 0, limit)
	for rows.Next() {
		link, err := scanLink(rows)
		if err != nil {
			return nil, 0, err
		}
		links = append(links, link)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate filtered links: %w", err)
	}
	return links, total, nil
}

func (s *Store) ListLinks(ctx context.Context, limit, offset int) ([]Link, int, error) {
	return s.ListLinksForActor(ctx, Actor{UserID: bootstrapAdminID, Permissions: allPermissions()}, limit, offset)
}

func (s *Store) ListLinksForDomain(ctx context.Context, domainID int64) ([]Link, error) {
	rows, err := s.db.QueryContext(ctx, linkSelect+`WHERE l.domain_id = ? ORDER BY l.id`, domainID)
	if err != nil {
		return nil, fmt.Errorf("list links for domain: %w", err)
	}
	defer rows.Close()
	links := make([]Link, 0)
	for rows.Next() {
		link, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		links = append(links, link)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate domain links: %w", err)
	}
	return links, nil
}

// ListLinksForDomainPage returns a bounded, keyset-paginated slice of links
// for a domain. A cursor based on the link ID keeps the background domain
// purge stable and avoids loading an unbounded number of links into memory.
func (s *Store) ListLinksForDomainPage(ctx context.Context, domainID, afterID int64, limit int) ([]Link, error) {
	if domainID <= 0 {
		return nil, ErrInvalidInput
	}
	if afterID < 0 {
		afterID = 0
	}
	if limit < 1 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx,
		linkSelect+`WHERE l.domain_id = ? AND l.id > ? ORDER BY l.id LIMIT ?`,
		domainID, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("list domain links page: %w", err)
	}
	defer rows.Close()
	links := make([]Link, 0, limit)
	for rows.Next() {
		link, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		links = append(links, link)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate domain links page: %w", err)
	}
	return links, nil
}

func (s *Store) UpdateLinkForActor(ctx context.Context, actor Actor, code, targetURL string, enabled bool, domainID int64, expiresAt *time.Time) (Link, error) {
	if !canManageLinks(actor) {
		return Link{}, ErrForbidden
	}
	if expiresAt == nil && !actor.HasPermission(PermissionLinksPermanent) {
		return Link{}, ErrForbidden
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Link{}, fmt.Errorf("begin update link: %w", err)
	}
	defer tx.Rollback()
	var id int64
	var ownerID int64
	if actor.HasPermission(PermissionLinksManageAll) {
		err = tx.QueryRowContext(ctx, `SELECT id, owner_user_id FROM links WHERE code = ?`, code).Scan(&id, &ownerID)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT id, owner_user_id FROM links WHERE code = ? AND owner_user_id = ?`, code, actor.UserID).Scan(&id, &ownerID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return Link{}, ErrNotFound
	}
	if err != nil {
		return Link{}, fmt.Errorf("find link for update: %w", err)
	}
	if err := checkDomainForActor(ctx, tx, domainID, actor); err != nil {
		return Link{}, err
	}
	var expires any
	if expiresAt != nil {
		expires = expiresAt.Unix()
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE links SET target_url = ?, enabled = ?, domain_id = ?, expires_at = ?, updated_at = ?
		WHERE id = ?`, targetURL, enabled, domainID, expires, time.Now().Unix(), id); err != nil {
		return Link{}, fmt.Errorf("update link: %w", err)
	}
	updated, err := scanLink(tx.QueryRowContext(ctx, linkSelect+`WHERE l.id = ?`, id))
	if err != nil {
		return Link{}, fmt.Errorf("read updated link: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Link{}, fmt.Errorf("commit update link: %w", err)
	}
	return updated, nil
}

// UpdateLink is the compatibility form used by the v1 server. It keeps the
// current domain and expiration and does not apply user authorization.
func (s *Store) UpdateLink(ctx context.Context, code, targetURL string, enabled bool) (Link, error) {
	current, err := s.GetLink(ctx, code)
	if err != nil {
		return Link{}, err
	}
	return s.updateLinkUnscoped(ctx, current, targetURL, enabled, current.DomainID, current.ExpiresAt)
}

func (s *Store) updateLinkUnscoped(ctx context.Context, current Link, targetURL string, enabled bool, domainID int64, expiresAt *time.Time) (Link, error) {
	var expires any
	if expiresAt != nil {
		expires = expiresAt.Unix()
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE links SET target_url = ?, enabled = ?, domain_id = ?, expires_at = ?, updated_at = ?
		WHERE code = ?`, targetURL, enabled, domainID, expires, time.Now().Unix(), current.Code)
	if err != nil {
		return Link{}, fmt.Errorf("update link: %w", err)
	}
	if err := requireAffected(result); err != nil {
		return Link{}, err
	}
	return s.GetLink(ctx, current.Code)
}

func (s *Store) DeleteLinkForActor(ctx context.Context, actor Actor, code string) error {
	if !canManageLinks(actor) {
		return ErrForbidden
	}
	query := `DELETE FROM links WHERE code = ?`
	args := []any{code}
	if !actor.HasPermission(PermissionLinksManageAll) {
		query += ` AND owner_user_id = ?`
		args = append(args, actor.UserID)
	}
	result, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("delete link: %w", err)
	}
	return requireAffected(result)
}

func (s *Store) DeleteLink(ctx context.Context, code string) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM links WHERE code = ?`, code)
	if err != nil {
		return fmt.Errorf("delete link: %w", err)
	}
	return requireAffected(result)
}

func (s *Store) ResolveLinkByHost(ctx context.Context, host, code string) (string, bool, error) {
	return s.ResolveLinkByHostAt(ctx, host, code, time.Now())
}

func (s *Store) ResolveLinkByHostAt(ctx context.Context, host, code string, now time.Time) (string, bool, error) {
	link, err := s.getLinkByHost(ctx, canonicalHostKey(host), code)
	if err != nil {
		return "", false, err
	}
	if !link.DomainValid {
		return "", false, ErrDomainUnavailable
	}
	if link.ExpiresAt != nil && !link.ExpiresAt.After(now) {
		return "", false, ErrLinkExpired
	}
	return link.TargetURL, link.Enabled, nil
}

func (s *Store) GetLinkByHost(ctx context.Context, host, code string) (Link, error) {
	link, err := s.getLinkByHost(ctx, canonicalHostKey(host), code)
	if err != nil {
		return Link{}, err
	}
	if !link.DomainValid {
		return Link{}, ErrDomainUnavailable
	}
	if link.ExpiresAt != nil && !link.ExpiresAt.After(time.Now()) {
		return Link{}, ErrLinkExpired
	}
	return link, nil
}

func (s *Store) getLinkByHost(ctx context.Context, host, code string) (Link, error) {
	return scanLink(s.db.QueryRowContext(ctx, linkSelect+`WHERE d.host_key = ? AND l.code = ?`, host, code))
}

// ResolveLink is retained for v1 callers that did not route by Host.
func (s *Store) ResolveLink(ctx context.Context, code string) (string, bool, error) {
	link, err := s.GetLink(ctx, code)
	if err != nil {
		return "", false, err
	}
	if link.ExpiresAt != nil && !link.ExpiresAt.After(time.Now()) {
		return "", false, ErrLinkExpired
	}
	return link.TargetURL, link.Enabled, nil
}

func (s *Store) DeleteExpiredLinks(ctx context.Context, now time.Time) (int, error) {
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM links WHERE expires_at IS NOT NULL AND expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, fmt.Errorf("delete expired links: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("read expired link count: %w", err)
	}
	return int(affected), nil
}

func scanLink(row rowScanner) (Link, error) {
	var (
		link                 Link
		code                 sql.NullString
		expiresAt, deletedAt sql.NullInt64
		createdAt, updatedAt int64
		ownerUsername        sql.NullString
		domainBaseURL        sql.NullString
		domainHostKey        sql.NullString
		domainZoneID         sql.NullString
		domainEnabled        bool
	)
	if err := row.Scan(&link.ID, &code, &link.TargetURL, &link.Enabled, &link.OwnerUserID, &link.DomainID,
		&expiresAt, &createdAt, &updatedAt, &ownerUsername, &domainBaseURL, &domainHostKey,
		&domainZoneID, &domainEnabled, &deletedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Link{}, ErrNotFound
		}
		return Link{}, fmt.Errorf("scan link: %w", err)
	}
	if code.Valid {
		link.Code = code.String
	}
	if ownerUsername.Valid {
		link.OwnerUsername = ownerUsername.String
	}
	if domainBaseURL.Valid {
		link.DomainBaseURL = domainBaseURL.String
	}
	if domainHostKey.Valid {
		link.DomainHostKey = domainHostKey.String
	}
	if domainZoneID.Valid {
		link.DomainCloudflareZoneID = domainZoneID.String
	}
	link.DomainEnabled = domainEnabled
	link.DomainValid = domainEnabled && !deletedAt.Valid
	if !link.DomainValid {
		if deletedAt.Valid {
			link.DomainInvalidReason = "domain_deleted"
		} else {
			link.DomainInvalidReason = "domain_disabled"
		}
	}
	if expiresAt.Valid {
		expires := unixTime(expiresAt.Int64)
		link.ExpiresAt = &expires
		link.Expired = !expires.After(time.Now())
	}
	link.CreatedAt = unixTime(createdAt)
	link.UpdatedAt = unixTime(updatedAt)
	return link, nil
}

func unixTime(value int64) time.Time {
	return time.Unix(value, 0).UTC()
}

func (s *Store) GetSetting(ctx context.Context, key string) (AppSetting, error) {
	var setting AppSetting
	var updatedAt int64
	if err := s.db.QueryRowContext(ctx, `SELECT key, value, updated_at FROM app_settings WHERE key = ?`, key).
		Scan(&setting.Key, &setting.Value, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AppSetting{}, ErrNotFound
		}
		return AppSetting{}, fmt.Errorf("get setting: %w", err)
	}
	setting.UpdatedAt = unixTime(updatedAt)
	return setting, nil
}

func (s *Store) GetSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM app_settings ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("list settings: %w", err)
	}
	defer rows.Close()
	settings := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, fmt.Errorf("scan setting: %w", err)
		}
		settings[key] = value
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate settings: %w", err)
	}
	return settings, nil
}

func (s *Store) UpdateSetting(ctx context.Context, key, value string) (AppSetting, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE app_settings SET value = ?, updated_at = ? WHERE key = ?`, value, time.Now().Unix(), key)
	if err != nil {
		return AppSetting{}, fmt.Errorf("update setting: %w", err)
	}
	if err := requireAffected(result); err != nil {
		return AppSetting{}, err
	}
	return s.GetSetting(ctx, key)
}

func (s *Store) UpdateSettings(ctx context.Context, values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin settings update: %w", err)
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	for key, value := range values {
		result, err := tx.ExecContext(ctx,
			`UPDATE app_settings SET value = ?, updated_at = ? WHERE key = ?`, value, now, key)
		if err != nil {
			return fmt.Errorf("update setting %s: %w", key, err)
		}
		if err := requireAffected(result); err != nil {
			return fmt.Errorf("update setting %s: %w", key, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit settings update: %w", err)
	}
	return nil
}

func allPermissions() map[string]bool {
	return map[string]bool{
		PermissionLinksCreate:          true,
		PermissionLinksManageOwn:       true,
		PermissionLinksPermanent:       true,
		PermissionLinksManageAll:       true,
		PermissionDomainsManage:        true,
		PermissionDomainsUseRestricted: true,
		PermissionSettingsManage:       true,
		PermissionUsersManage:          true,
	}
}

func isUniqueConstraint(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint")
}

func requireAffected(result sql.Result) error {
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read affected rows: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	return nil
}

func generateShortCode(secret string, id int64, collision int) string {
	mac := hmac.New(sha256.New, []byte(secret))
	message := strconv.AppendInt(make([]byte, 0, 24), id, 10)
	message = append(message, ':')
	message = strconv.AppendInt(message, int64(collision), 10)
	_, _ = mac.Write(message)

	// Reduce the big-endian digest modulo 62^8 without allocating a big.Int.
	var number uint64
	for _, value := range mac.Sum(nil) {
		number = (number*256 + uint64(value)) % shortCodeSpace
	}

	code := make([]byte, shortCodeLength)
	for i := shortCodeLength - 1; i >= 0; i-- {
		code[i] = base62Alphabet[number%uint64(len(base62Alphabet))]
		number /= uint64(len(base62Alphabet))
	}
	return string(code)
}
