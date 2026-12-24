// Package store defines split persistence interfaces for AttestKit:
//   - SpentNonceStore: ephemeral single-use challenge consumption (Memory / Redis SETNX)
//   - DeviceKeyStore: durable hardware-key persistence with atomic 32-bit counter window,
//     retroactive Android cert_serials, and Apple receipt refresh leases (Memory / Postgres)
package store

import (
	"context"
	"errors"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

var (
	// ErrKeyNotFound indicates the attested key ID is unknown (triggers REATTEST_REQUIRED).
	ErrKeyNotFound = errors.New("attested device key not found")
	// ErrKeyExists indicates a duplicate INSERT-only key registration attempt (409 Conflict).
	ErrKeyExists = errors.New("attested device key already exists")
)

// SpentNonceStore records consumed challenge IDs for their remaining TTL.
// Implementations MUST execute consumption atomically (e.g., Redis SETNX).
type SpentNonceStore interface {
	// Consume marks challengeID as spent for ttl. Returns true if this call
	// successfully claimed the challenge, or false if it was already consumed.
	Consume(ctx context.Context, challengeID string, ttl time.Duration) (claimed bool, err error)
}

// DeviceKey represents a durably registered hardware-attested public key.
type DeviceKey struct {
	KeyID                string
	Provider             verdict.Provider
	AppID                string
	Environment          verdict.Environment
	PublicKeyPKIX        []byte
	SecurityLevel        verdict.SecurityLevel
	VerifiedBootState    string
	OSPatchLevel         int
	AttestationVersion   int
	CertSerials          []string // Android Key Attestation non-root cert serials (lowercase hex, no leading zeros)
	SignCount            uint32   // Highest observed iOS App Attest assertion counter
	SeenBitmap           uint32   // 32-slot sliding out-of-order bitmap below SignCount
	ReceiptCMS           []byte   // Validated Apple App Attest PKCS#7/CMS receipt
	RiskMetric           int      // Latest Apple 30-day key-churn metric (0 if unavailable)
	ReceiptNextRefreshAt time.Time
	Revoked              bool
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

// DeviceKeyStore persists durable hardware keys and enforces atomic replay counters.
type DeviceKeyStore interface {
	// CreateKey inserts a newly attested key. MUST fail with ErrKeyExists if KeyID
	// already exists (INSERT-only semantics prevent resetting counters or fraud flags).
	CreateKey(ctx context.Context, key *DeviceKey) error

	// GetKey fetches a registered key by KeyID, returning ErrKeyNotFound if absent.
	GetKey(ctx context.Context, keyID string) (*DeviceKey, error)

	// AdvanceCounter atomically validates and records an iOS App Attest signCount
	// using a 32-slot out-of-order sliding window:
	//   - count == 0 is always rejected (assertions require signCount >= 1).
	//   - Forward jumps (count > highest) are always accepted; if delta >= 32, bitmap resets to 1.
	//   - Out-of-order arrivals within [highest-31, highest] are accepted iff unseen.
	//   - Duplicate counts or counts older than highest-31 are rejected (accepted=false).
	AdvanceCounter(ctx context.Context, keyID string, count uint32) (accepted bool, err error)

	// UpdateReceipt updates the validated Apple receipt, risk metric, and next refresh schedule.
	UpdateReceipt(ctx context.Context, keyID string, receiptCMS []byte, riskMetric int, nextRefresh time.Time) error

	// ClaimReceiptsDueForRefresh atomically claims up to limit iOS keys whose receipts are
	// due for refresh before now, setting a temporary lease so multi-replica workers do not collide.
	ClaimReceiptsDueForRefresh(ctx context.Context, now time.Time, leaseDuration time.Duration, limit int) ([]*DeviceKey, error)
}
