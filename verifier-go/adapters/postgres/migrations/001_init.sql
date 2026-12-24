-- AttestKit v0.1 Durable DeviceKeyStore Schema (PostgreSQL 14+)

CREATE TABLE IF NOT EXISTS attestkit_device_keys (
    key_id                  TEXT PRIMARY KEY,
    provider                TEXT NOT NULL,
    app_id                  TEXT NOT NULL,
    environment             TEXT NOT NULL,
    public_key_pkix         BYTEA NOT NULL,
    security_level          TEXT NOT NULL DEFAULT 'UNKNOWN',
    verified_boot_state     TEXT NOT NULL DEFAULT '',
    os_patch_level          INTEGER NOT NULL DEFAULT 0,
    attestation_version     INTEGER NOT NULL DEFAULT 0,
    cert_serials            TEXT[] NOT NULL DEFAULT '{}',
    -- Stored as BIGINT to safely hold unsigned 32-bit values (0..4294967295) without signed overflow.
    sign_count              BIGINT NOT NULL DEFAULT 0 CHECK (sign_count >= 0 AND sign_count <= 4294967295),
    seen_bitmap             BIGINT NOT NULL DEFAULT 0 CHECK (seen_bitmap >= 0 AND seen_bitmap <= 4294967295),
    receipt_cms             BYTEA,
    risk_metric             INTEGER NOT NULL DEFAULT 0,
    receipt_next_refresh_at TIMESTAMPTZ,
    revoked                 BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Index powering multi-replica FOR UPDATE SKIP LOCKED Apple receipt refresh leasing.
CREATE INDEX IF NOT EXISTS idx_attestkit_keys_receipt_refresh
    ON attestkit_device_keys (receipt_next_refresh_at)
    WHERE receipt_cms IS NOT NULL AND revoked = FALSE;

-- Index for operational keybox revocation audits.
CREATE INDEX IF NOT EXISTS idx_attestkit_keys_cert_serials
    ON attestkit_device_keys USING GIN (cert_serials);
