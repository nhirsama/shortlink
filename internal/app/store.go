package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	shortCodeLength = 8
	base62Alphabet  = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

var (
	ErrNotFound = errors.New("link not found")

	//go:embed migrations/*.sql
	migrations embed.FS
)

type Link struct {
	ID        int64     `json:"id"`
	Code      string    `json:"code"`
	TargetURL string    `json:"target_url"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Store struct {
	db *sql.DB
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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
		if _, err := s.db.ExecContext(ctx, string(migration)); err != nil {
			return fmt.Errorf("run migration %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func (s *Store) CreateLink(ctx context.Context, targetURL, secret string) (Link, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Link{}, fmt.Errorf("begin create link: %w", err)
	}
	defer tx.Rollback()

	now := time.Now().UTC().Unix()
	result, err := tx.ExecContext(ctx,
		`INSERT INTO links (code, target_url, enabled, created_at, updated_at) VALUES (NULL, ?, 1, ?, ?)`,
		targetURL, now, now,
	)
	if err != nil {
		return Link{}, fmt.Errorf("insert link: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return Link{}, fmt.Errorf("read inserted link id: %w", err)
	}

	var code string
	for collision := 0; collision < 16; collision++ {
		code = generateShortCode(secret, id, collision)
		_, err = tx.ExecContext(ctx, `UPDATE links SET code = ? WHERE id = ?`, code, id)
		if err == nil {
			break
		}
		if !strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return Link{}, fmt.Errorf("assign short code: %w", err)
		}
	}
	if err != nil {
		return Link{}, errors.New("could not allocate a unique short code")
	}
	if err := tx.Commit(); err != nil {
		return Link{}, fmt.Errorf("commit create link: %w", err)
	}
	return s.GetLink(ctx, code)
}

func (s *Store) GetLink(ctx context.Context, code string) (Link, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, code, target_url, enabled, created_at, updated_at FROM links WHERE code = ?`,
		code,
	)
	return scanLink(row)
}

func (s *Store) ListLinks(ctx context.Context, limit, offset int) ([]Link, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM links`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count links: %w", err)
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, code, target_url, enabled, created_at, updated_at FROM links ORDER BY id DESC LIMIT ? OFFSET ?`,
		limit, offset,
	)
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

func (s *Store) UpdateLink(ctx context.Context, code, targetURL string, enabled bool) (Link, error) {
	now := time.Now().UTC().Unix()
	result, err := s.db.ExecContext(ctx,
		`UPDATE links SET target_url = ?, enabled = ?, updated_at = ? WHERE code = ?`,
		targetURL, boolInt(enabled), now, code,
	)
	if err != nil {
		return Link{}, fmt.Errorf("update link: %w", err)
	}
	if err := requireAffected(result); err != nil {
		return Link{}, err
	}
	return s.GetLink(ctx, code)
}

func (s *Store) DeleteLink(ctx context.Context, code string) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM links WHERE code = ?`, code)
	if err != nil {
		return fmt.Errorf("delete link: %w", err)
	}
	return requireAffected(result)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanLink(row rowScanner) (Link, error) {
	var (
		link                 Link
		enabled              int
		createdAt, updatedAt int64
	)
	if err := row.Scan(&link.ID, &link.Code, &link.TargetURL, &enabled, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Link{}, ErrNotFound
		}
		return Link{}, fmt.Errorf("scan link: %w", err)
	}
	link.Enabled = enabled == 1
	link.CreatedAt = time.Unix(createdAt, 0).UTC()
	link.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return link, nil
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

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func generateShortCode(secret string, id int64, collision int) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d:%d", id, collision)
	number := new(big.Int).SetBytes(mac.Sum(nil))

	base := big.NewInt(int64(len(base62Alphabet)))
	space := new(big.Int).Exp(base, big.NewInt(shortCodeLength), nil)
	number.Mod(number, space)

	code := make([]byte, shortCodeLength)
	remainder := new(big.Int)
	for i := shortCodeLength - 1; i >= 0; i-- {
		number.QuoRem(number, base, remainder)
		code[i] = base62Alphabet[remainder.Int64()]
	}
	return string(code)
}
