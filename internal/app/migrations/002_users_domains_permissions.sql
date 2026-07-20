CREATE TABLE roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE role_permissions (
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

INSERT INTO roles (id, name, created_at, updated_at) VALUES
    (1, 'admin', unixepoch(), unixepoch()),
    (2, 'user', unixepoch(), unixepoch());

INSERT INTO permissions (id, key, description) VALUES
    (1, 'links.create', 'Create short links'),
    (2, 'links.manage_own', 'Manage links owned by the user'),
    (3, 'links.permanent', 'Create links without an expiration time'),
    (4, 'links.manage_all', 'Manage links owned by any user'),
    (5, 'domains.manage', 'Manage short-link domains'),
    (6, 'domains.use_restricted', 'Use administrator-only domains'),
    (7, 'settings.manage', 'Manage application settings'),
    (8, 'users.manage', 'Manage users and roles');

INSERT INTO role_permissions (role_id, permission_id)
SELECT 1, id FROM permissions;

INSERT INTO role_permissions (role_id, permission_id) VALUES
    (2, 1),
    (2, 2);

CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    username_key TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    session_version INTEGER NOT NULL DEFAULT 1 CHECK (session_version > 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

INSERT INTO users (
    id, username, username_key, password_hash, role_id, enabled,
    session_version, created_at, updated_at
) VALUES (
    1, '__bootstrap_admin__', '__bootstrap_admin__', '', 1, 1,
    1, unixepoch(), unixepoch()
);

CREATE INDEX idx_users_role_id ON users(role_id);

CREATE TABLE domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    base_url TEXT NOT NULL,
    host_key TEXT NOT NULL,
    access_scope TEXT NOT NULL DEFAULT 'users'
        CHECK (access_scope IN ('users', 'admins')),
    required_permission TEXT REFERENCES permissions(key) ON UPDATE CASCADE ON DELETE RESTRICT,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    cloudflare_zone_id TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER
);

INSERT INTO domains (
    id, base_url, host_key, access_scope, required_permission, enabled,
    cloudflare_zone_id, created_at, updated_at, deleted_at
) VALUES (
    1, 'https://bootstrap.invalid', 'bootstrap.invalid', 'users', NULL, 0,
    NULL, unixepoch(), unixepoch(), NULL
);

CREATE UNIQUE INDEX idx_domains_active_host_key
    ON domains(host_key COLLATE NOCASE)
    WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX idx_domains_active_base_url
    ON domains(base_url COLLATE NOCASE)
    WHERE deleted_at IS NULL;
CREATE INDEX idx_domains_host_key ON domains(host_key COLLATE NOCASE);
CREATE INDEX idx_domains_deleted_at ON domains(deleted_at, id DESC);

CREATE TABLE links_v2 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE,
    target_url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE RESTRICT,
    expires_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

INSERT INTO links_v2 (
    id, code, target_url, enabled, owner_user_id, domain_id, expires_at,
    created_at, updated_at
)
SELECT
    id, code, target_url, enabled, 1, 1, NULL, created_at, updated_at
FROM links;

DROP TABLE links;
ALTER TABLE links_v2 RENAME TO links;

CREATE INDEX idx_links_created_at ON links(created_at DESC);
CREATE INDEX idx_links_owner_id ON links(owner_user_id, id DESC);
CREATE INDEX idx_links_domain_id ON links(domain_id, id DESC);
CREATE INDEX idx_links_expires_at
    ON links(expires_at)
    WHERE expires_at IS NOT NULL;

CREATE TABLE app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

INSERT INTO app_settings (key, value, updated_at) VALUES
    ('registration_enabled', 'true', unixepoch()),
    ('rate_limit_global_per_minute', '120', unixepoch()),
    ('rate_limit_login_per_minute', '5', unixepoch()),
    ('rate_limit_register_per_hour', '5', unixepoch()),
    ('rate_limit_link_create_per_minute', '10', unixepoch()),
    ('rate_limit_write_per_minute', '30', unixepoch()),
    ('cleanup_hour', '0', unixepoch()),
    ('cloudflare_edge_ttl_seconds', '300', unixepoch());
