INSERT INTO app_settings (key, value, updated_at) VALUES
    ('url_safety_enabled', 'true', unixepoch()),
    ('url_safety_fail_closed', 'true', unixepoch()),
    ('url_safety_block_private_hosts', 'true', unixepoch()),
    ('url_safety_blocked_hosts', '', unixepoch()),
    ('url_safety_google_api_key', '', unixepoch()),
    ('url_safety_urlhaus_auth_key', '', unixepoch()),
    ('url_safety_urlhaus_enabled', 'false', unixepoch());
