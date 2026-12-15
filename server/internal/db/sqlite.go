package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store holds separated SQLite write (serialized) and read (concurrent WAL) connection pools.
type Store struct {
	Write *sql.DB
	Read  *sql.DB
	path  string
}

// Open initializes the SQLite database at dbPath, applies production PRAGMAs,
// runs embedded idempotent schema migrations, and sets up separated write/read pools.
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("db: database path must not be empty")
	}

	isMemory := isMemoryPath(dbPath)
	cleanPath := dbPath
	if !isMemory {
		absPath, err := filepath.Abs(dbPath)
		if err != nil {
			return nil, fmt.Errorf("db: resolve path %q: %w", dbPath, err)
		}
		cleanPath = absPath
		dir := filepath.Dir(cleanPath)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("db: create parent directory %q: %w", dir, err)
		}
	}

	writeDSN := buildDSN(cleanPath, isMemory, false)
	writeDB, err := sql.Open("sqlite", writeDSN)
	if err != nil {
		return nil, fmt.Errorf("db: open write pool: %w", err)
	}
	// Strictly serialize writers via a single connection to eliminate SQLITE_BUSY write contention.
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := writeDB.PingContext(ctx); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("db: ping write pool: %w", err)
	}

	if err := applyWritePragmas(ctx, writeDB, isMemory); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	if err := runMigrations(ctx, writeDB); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	if isMemory {
		return &Store{
			Write: writeDB,
			Read:  writeDB,
			path:  cleanPath,
		}, nil
	}

	readDSN := buildDSN(cleanPath, false, true)
	readDB, err := sql.Open("sqlite", readDSN)
	if err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("db: open read pool: %w", err)
	}
	maxReadConns := runtime.NumCPU()
	if maxReadConns < 4 {
		maxReadConns = 4
	}
	readDB.SetMaxOpenConns(maxReadConns)
	readDB.SetMaxIdleConns(maxReadConns)
	readDB.SetConnMaxLifetime(0)

	if err := readDB.PingContext(ctx); err != nil {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, fmt.Errorf("db: ping read pool: %w", err)
	}

	return &Store{
		Write: writeDB,
		Read:  readDB,
		path:  cleanPath,
	}, nil
}

// Path returns the resolved database path (or ":memory:").
func (s *Store) Path() string {
	return s.path
}

// WithWriteTx executes fn inside a serialized write transaction with automatic rollback on error or panic.
func (s *Store) WithWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) (err error) {
	tx, err := s.Write.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("db: begin write tx: %w", err)
	}
	defer func() {
		if r := recover(); r != nil {
			_ = tx.Rollback()
			panic(r)
		}
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("db: commit write tx: %w", err)
	}
	return nil
}

// Checkpoint flushes and truncates the WAL journal (intended for graceful shutdown).
func (s *Store) Checkpoint(ctx context.Context) error {
	var busy, logFrames, checkpointed int
	if err := s.Write.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("db: wal_checkpoint(TRUNCATE): %w", err)
	}
	return nil
}

// BackupTo performs an online zero-downtime hot backup using SQLite's VACUUM INTO.
func (s *Store) BackupTo(ctx context.Context, destPath string) error {
	if strings.TrimSpace(destPath) == "" {
		return errors.New("db: backup destination path must not be empty")
	}
	absDest, err := filepath.Abs(destPath)
	if err != nil {
		return fmt.Errorf("db: resolve backup destination %q: %w", destPath, err)
	}
	if !isMemoryPath(s.path) && strings.EqualFold(absDest, s.path) {
		return errors.New("db: backup destination cannot be the active database file")
	}

	if err := os.MkdirAll(filepath.Dir(absDest), 0o755); err != nil {
		return fmt.Errorf("db: create backup parent directory: %w", err)
	}

	if info, statErr := os.Stat(absDest); statErr == nil {
		if info.IsDir() {
			return fmt.Errorf("db: backup destination %q is a directory", absDest)
		}
		if err := os.Remove(absDest); err != nil {
			return fmt.Errorf("db: remove existing backup file %q: %w", absDest, err)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("db: stat backup destination %q: %w", absDest, statErr)
	}

	if _, err := s.Write.ExecContext(ctx, "VACUUM INTO ?", absDest); err != nil {
		return fmt.Errorf("db: vacuum into %q: %w", absDest, err)
	}
	return nil
}

// Close safely closes both read and write connection pools.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.Read != nil && s.Read != s.Write {
		if err := s.Read.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close read pool: %w", err))
		}
	}
	if s.Write != nil {
		if err := s.Write.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close write pool: %w", err))
		}
	}
	return errors.Join(errs...)
}

func isMemoryPath(dbPath string) bool {
	return dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:")
}

func buildDSN(dbPath string, isMemory bool, readOnly bool) string {
	params := url.Values{}
	if readOnly {
		params.Add("_pragma", "query_only(ON)")
		params.Add("_pragma", "busy_timeout(5000)")
		params.Add("_pragma", "foreign_keys(ON)")
		params.Add("_pragma", "temp_store(MEMORY)")
		params.Add("_pragma", "cache_size(-32000)")
	} else {
		params.Add("_pragma", "foreign_keys(ON)")
		params.Add("_pragma", "busy_timeout(5000)")
		params.Add("_pragma", "temp_store(MEMORY)")
		params.Add("_pragma", "cache_size(-32000)")
		if !isMemory {
			params.Add("_pragma", "journal_mode(WAL)")
			params.Add("_pragma", "synchronous(NORMAL)")
		}
	}

	if isMemory {
		if strings.Contains(dbPath, "?") {
			return dbPath + "&" + params.Encode()
		}
		return dbPath + "?" + params.Encode()
	}

	// Build a proper file: URI so paths with spaces, '#', or Windows drive letters work reliably.
	slashed := filepath.ToSlash(dbPath)
	u := url.URL{
		Scheme:   "file",
		Opaque:   escapeURIPath(slashed),
		RawQuery: params.Encode(),
	}
	return u.String()
}

// escapeURIPath encodes path segments for SQLite file: URIs while preserving '/' and Windows drive colons.
func escapeURIPath(slashed string) string {
	parts := strings.Split(slashed, "/")
	for i, p := range parts {
		if i == 0 && len(p) == 2 && p[1] == ':' {
			// Keep Windows drive letter like "C:" unescaped.
			continue
		}
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func applyWritePragmas(ctx context.Context, writeDB *sql.DB, isMemory bool) error {
	pragmas := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA temp_store = MEMORY",
		"PRAGMA cache_size = -32000",
	}
	if !isMemory {
		pragmas = append([]string{
			"PRAGMA journal_mode = WAL",
			"PRAGMA synchronous = NORMAL",
		}, pragmas...)
	}

	for _, stmt := range pragmas {
		if _, err := writeDB.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("db: exec %q: %w", stmt, err)
		}
	}
	return nil
}

func runMigrations(ctx context.Context, writeDB *sql.DB) error {
	const createMigrationsTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version TEXT PRIMARY KEY,
	applied_at_ms INTEGER NOT NULL
);`
	if _, err := writeDB.ExecContext(ctx, createMigrationsTable); err != nil {
		return fmt.Errorf("db: create schema_migrations table: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("db: read embedded migrations: %w", err)
	}

	var versions []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		versions = append(versions, entry.Name())
	}
	sort.Strings(versions)

	for _, version := range versions {
		var alreadyApplied int
		err := writeDB.QueryRowContext(ctx, "SELECT COUNT(1) FROM schema_migrations WHERE version = ?", version).Scan(&alreadyApplied)
		if err != nil {
			return fmt.Errorf("db: check migration %q: %w", version, err)
		}
		if alreadyApplied > 0 {
			continue
		}

		sqlBytes, err := migrationsFS.ReadFile("migrations/" + version)
		if err != nil {
			return fmt.Errorf("db: read migration file %q: %w", version, err)
		}

		tx, err := writeDB.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("db: begin migration %q tx: %w", version, err)
		}
		if _, err := tx.ExecContext(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("db: apply migration %q: %w", version, err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?, ?)", version, time.Now().UTC().UnixMilli()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("db: record migration %q: %w", version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("db: commit migration %q: %w", version, err)
		}
	}
	return nil
}
