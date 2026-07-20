ALTER TABLE domains ADD COLUMN is_primary INTEGER NOT NULL DEFAULT 0
    CHECK (is_primary IN (0, 1));

CREATE UNIQUE INDEX idx_domains_single_primary
    ON domains(is_primary)
    WHERE is_primary = 1 AND deleted_at IS NULL;
