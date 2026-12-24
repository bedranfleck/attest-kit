// Package postgresstore implements durable store.DeviceKeyStore backed by PostgreSQL
// using pgx/v5. Enforces INSERT-only key registration, atomic 32-bit sliding counter
// windows in a single UPDATE statement, persisted Android cert_serials, and multi-replica
// FOR UPDATE SKIP LOCKED Apple receipt refresh leasing.
package postgresstore

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

//go:embed migrations/001_init.sql
var InitMigrationSQL string

var _ store.DeviceKeyStore = (*DeviceKeyStore)(nil)

// DeviceKeyStore is a PostgreSQL-backed durable DeviceKeyStore.
type DeviceKeyStore struct {
	pool *pgxpool.Pool
}

// NewDeviceKeyStore wraps an initialized pgxpool.Pool.
func NewDeviceKeyStore(pool *pgxpool.Pool) (*DeviceKeyStore, error) {
	if pool == nil {
		return nil, errors.New("pgxpool.Pool is required")
	}
	return &DeviceKeyStore{pool: pool}, nil
}

// Migrate applies the embedded idempotent schema DDL.
func (s *DeviceKeyStore) Migrate(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, InitMigrationSQL)
	return err
}

// CreateKey performs INSERT-only key registration, returning store.ErrKeyExists on PK conflict.
func (s *DeviceKeyStore) CreateKey(ctx context.Context, k *store.DeviceKey) error {
	var nextRefresh *time.Time
	if !k.ReceiptNextRefreshAt.IsZero() {
		t := k.ReceiptNextRefreshAt.UTC()
		nextRefresh = &t
	}
	serials := k.CertSerials
	if serials == nil {
		serials = []string{}
	}

	_, err := s.pool.Exec(ctx, `
		INSERT INTO attestkit_device_keys (
			key_id, provider, app_id, environment, public_key_pkix,
			security_level, verified_boot_state, os_patch_level, attestation_version,
			cert_serials, sign_count, seen_bitmap, receipt_cms, risk_metric,
			receipt_next_refresh_at, revoked, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8, $9,
			$10, $11, $12, $13, $14,
			$15, $16, NOW(), NOW()
		)`,
		k.KeyID, string(k.Provider), k.AppID, string(k.Environment), k.PublicKeyPKIX,
		string(k.SecurityLevel), k.VerifiedBootState, k.OSPatchLevel, k.AttestationVersion,
		serials, int64(k.SignCount), int64(k.SeenBitmap), k.ReceiptCMS, k.RiskMetric,
		nextRefresh, k.Revoked,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return store.ErrKeyExists
		}
		return fmt.Errorf("postgres CreateKey: %w", err)
	}
	return nil
}

// GetKey fetches a registered DeviceKey or returns store.ErrKeyNotFound.
func (s *DeviceKeyStore) GetKey(ctx context.Context, keyID string) (*store.DeviceKey, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT
			key_id, provider, app_id, environment, public_key_pkix,
			security_level, verified_boot_state, os_patch_level, attestation_version,
			cert_serials, sign_count, seen_bitmap, receipt_cms, risk_metric,
			receipt_next_refresh_at, revoked, created_at, updated_at
		FROM attestkit_device_keys
		WHERE key_id = $1
	`, keyID)

	k, err := scanKey(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrKeyNotFound
	}
	return k, err
}

// AdvanceCounter atomically updates the 32-slot sliding assertion counter window in a
// single SQL UPDATE statement using BIGINT arithmetic (safe across all uint32 values).
func (s *DeviceKeyStore) AdvanceCounter(ctx context.Context, keyID string, count uint32) (bool, error) {
	if count == 0 {
		return false, nil
	}

	tag, err := s.pool.Exec(ctx, `
		UPDATE attestkit_device_keys
		SET
			seen_bitmap = CASE
				WHEN sign_count = 0 THEN 1
				WHEN $2::BIGINT > sign_count THEN
					CASE
						WHEN ($2::BIGINT - sign_count) >= 32 THEN 1
						ELSE (((seen_bitmap << ($2::BIGINT - sign_count)::INT) & 4294967295) | 1)
					END
				ELSE (seen_bitmap | (1::BIGINT << (sign_count - $2::BIGINT)::INT))
			END,
			sign_count = GREATEST(sign_count, $2::BIGINT),
			updated_at = NOW()
		WHERE key_id = $1
		  AND (
			sign_count = 0
			OR $2::BIGINT > sign_count
			OR (
				(sign_count - $2::BIGINT) < 32
				AND (seen_bitmap & (1::BIGINT << (sign_count - $2::BIGINT)::INT)) = 0
			)
		  )
	`, keyID, int64(count))
	if err != nil {
		return false, fmt.Errorf("postgres AdvanceCounter: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}

	// Distinguish missing key from rejected replay.
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM attestkit_device_keys WHERE key_id = $1)`, keyID).Scan(&exists); err != nil {
		return false, err
	}
	if !exists {
		return false, store.ErrKeyNotFound
	}
	return false, nil
}

// UpdateReceipt persists a refreshed validated Apple receipt and risk metric.
func (s *DeviceKeyStore) UpdateReceipt(ctx context.Context, keyID string, receiptCMS []byte, riskMetric int, nextRefresh time.Time) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE attestkit_device_keys
		SET receipt_cms = $2,
		    risk_metric = $3,
		    receipt_next_refresh_at = $4,
		    updated_at = NOW()
		WHERE key_id = $1
	`, keyID, receiptCMS, riskMetric, nextRefresh.UTC())
	if err != nil {
		return fmt.Errorf("postgres UpdateReceipt: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrKeyNotFound
	}
	return nil
}

// ClaimReceiptsDueForRefresh atomically leases up to limit keys using FOR UPDATE SKIP LOCKED
// so multi-replica receipt workers never submit duplicate requests to Apple.
func (s *DeviceKeyStore) ClaimReceiptsDueForRefresh(ctx context.Context, now time.Time, leaseDuration time.Duration, limit int) ([]*store.DeviceKey, error) {
	if limit <= 0 {
		limit = 25
	}
	leaseUntil := now.Add(leaseDuration).UTC()
	rows, err := s.pool.Query(ctx, `
		WITH due AS (
			SELECT key_id
			FROM attestkit_device_keys
			WHERE receipt_cms IS NOT NULL
			  AND revoked = FALSE
			  AND (receipt_next_refresh_at IS NULL OR receipt_next_refresh_at <= $1)
			ORDER BY receipt_next_refresh_at ASC NULLS FIRST
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE attestkit_device_keys k
		SET receipt_next_refresh_at = $3,
		    updated_at = NOW()
		FROM due
		WHERE k.key_id = due.key_id
		RETURNING
			k.key_id, k.provider, k.app_id, k.environment, k.public_key_pkix,
			k.security_level, k.verified_boot_state, k.os_patch_level, k.attestation_version,
			k.cert_serials, k.sign_count, k.seen_bitmap, k.receipt_cms, k.risk_metric,
			k.receipt_next_refresh_at, k.revoked, k.created_at, k.updated_at
	`, now.UTC(), limit, leaseUntil)
	if err != nil {
		return nil, fmt.Errorf("postgres ClaimReceiptsDueForRefresh: %w", err)
	}
	defer rows.Close()

	var out []*store.DeviceKey
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanKey(r rowScanner) (*store.DeviceKey, error) {
	var (
		k          store.DeviceKey
		prov, env  string
		secLevel   string
		signCount  int64
		seenBitmap int64
		nextRef    *time.Time
	)
	err := r.Scan(
		&k.KeyID, &prov, &k.AppID, &env, &k.PublicKeyPKIX,
		&secLevel, &k.VerifiedBootState, &k.OSPatchLevel, &k.AttestationVersion,
		&k.CertSerials, &signCount, &seenBitmap, &k.ReceiptCMS, &k.RiskMetric,
		&nextRef, &k.Revoked, &k.CreatedAt, &k.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	k.Provider = verdict.Provider(prov)
	k.Environment = verdict.Environment(env)
	k.SecurityLevel = verdict.SecurityLevel(secLevel)
	k.SignCount = uint32(signCount)
	k.SeenBitmap = uint32(seenBitmap)
	if nextRef != nil {
		k.ReceiptNextRefreshAt = *nextRef
	}
	return &k, nil
}
