// Package challenge implements stateless HMAC-SHA256 challenge issuance
// and single-use atomic challenge redemption backed by SpentNonceStore.
package challenge

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

const (
	// DefaultTTL is the default server-enforced challenge validity window (120s).
	DefaultTTL = 120 * time.Second
	// MaxTTL caps challenge lifetime to limit replay cache retention.
	MaxTTL = 300 * time.Second
)

// Purpose separates attestation bootstrap challenges from Mode A assertion challenges.
type Purpose string

const (
	PurposeAttest Purpose = "attest"
	PurposeAssert Purpose = "assert"
)

var (
	ErrInvalidChallenge = errors.New("invalid or malformed challenge")
	ErrExpiredChallenge = errors.New("challenge expired")
	ErrReplayedChallenge = errors.New("challenge already consumed")
	ErrBindingMismatch  = errors.New("challenge binding mismatch")
)

// TokenPayload is the compact JSON payload protected by HMAC-SHA256 inside challenge_id.
type TokenPayload struct {
	ID        string           `json:"id"`
	NonceHash string           `json:"nh"`
	Purpose   Purpose          `json:"pur"`
	Provider  verdict.Provider `json:"prv"`
	KeyID     string           `json:"kid,omitempty"`
	IssuedAt  int64            `json:"iat"`
	ExpiresAt int64            `json:"exp"`
}

// IssuedChallenge is returned by POST /v1/challenges.
type IssuedChallenge struct {
	ChallengeID string `json:"challenge_id"`
	Nonce       string `json:"nonce"`
	IssuedAt    int64  `json:"issued_at"`
	ExpiresAt   int64  `json:"expires_at"`
}

// Manager issues stateless HMAC-signed challenges and redeems them atomically.
type Manager struct {
	secret []byte
	ttl    time.Duration
	spent  store.SpentNonceStore
	now    func() time.Time
}

// NewManager creates a stateless HMAC challenge manager.
// secret MUST be at least 32 high-entropy bytes in production.
func NewManager(secret []byte, ttl time.Duration, spent store.SpentNonceStore) (*Manager, error) {
	if len(secret) < 16 {
		return nil, errors.New("challenge HMAC secret must be at least 16 bytes (32+ recommended)")
	}
	if spent == nil {
		return nil, errors.New("SpentNonceStore is required")
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}
	secCopy := make([]byte, len(secret))
	copy(secCopy, secret)
	return &Manager{
		secret: secCopy,
		ttl:    ttl,
		spent:  spent,
		now:    time.Now,
	}, nil
}

// Issue generates a stateless HMAC-signed challenge without touching any database.
func (m *Manager) Issue(purpose Purpose, provider verdict.Provider, keyID string) (*IssuedChallenge, error) {
	if purpose != PurposeAttest && purpose != PurposeAssert {
		return nil, fmt.Errorf("%w: invalid purpose %q", ErrInvalidChallenge, purpose)
	}
	if !provider.Valid() {
		return nil, fmt.Errorf("%w: invalid provider %q", ErrInvalidChallenge, provider)
	}
	if purpose == PurposeAssert && provider.IsKeyBased() && keyID == "" {
		return nil, fmt.Errorf("%w: key_id is required for assert challenges on %s", ErrInvalidChallenge, provider)
	}
	if purpose == PurposeAttest || !provider.IsKeyBased() {
		keyID = ""
	}

	var idBytes [16]byte
	var nonceBytes [32]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fmt.Errorf("generate challenge id: %w", err)
	}
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	nonceB64 := base64.RawURLEncoding.EncodeToString(nonceBytes[:])
	nonceSum := sha256.Sum256([]byte(nonceB64))

	now := m.now().UTC()
	exp := now.Add(m.ttl)

	payload := TokenPayload{
		ID:        "ch_" + base64.RawURLEncoding.EncodeToString(idBytes[:]),
		NonceHash: hex.EncodeToString(nonceSum[:]),
		Purpose:   purpose,
		Provider:  provider,
		KeyID:     keyID,
		IssuedAt:  now.Unix(),
		ExpiresAt: exp.Unix(),
	}

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal challenge payload: %w", err)
	}
	encPayload := base64.RawURLEncoding.EncodeToString(rawJSON)
	sig := m.sign("v1." + encPayload)
	encSig := base64.RawURLEncoding.EncodeToString(sig)

	return &IssuedChallenge{
		ChallengeID: "v1." + encPayload + "." + encSig,
		Nonce:       nonceB64,
		IssuedAt:    payload.IssuedAt,
		ExpiresAt:   payload.ExpiresAt,
	}, nil
}

// VerifyAndConsume validates the HMAC, expiry, nonce hash, and (purpose, provider, keyID)
// binding, then atomically consumes the challenge ID in SpentNonceStore.
func (m *Manager) VerifyAndConsume(
	ctx context.Context,
	challengeID string,
	nonceB64 string,
	expectedPurpose Purpose,
	expectedProvider verdict.Provider,
	expectedKeyID string,
) (*TokenPayload, error) {
	payload, err := m.VerifyStateless(challengeID, nonceB64, expectedPurpose, expectedProvider, expectedKeyID)
	if err != nil {
		return nil, err
	}

	remaining := time.Until(time.Unix(payload.ExpiresAt, 0))
	if m.now != nil {
		remaining = time.Unix(payload.ExpiresAt, 0).Sub(m.now().UTC())
	}
	if remaining < time.Second {
		remaining = time.Second
	}
	// Keep spent marker slightly past expiry to guard against sub-second clock boundaries.
	claimed, err := m.spent.Consume(ctx, payload.ID, remaining+5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("consume challenge: %w", err)
	}
	if !claimed {
		return nil, ErrReplayedChallenge
	}
	return payload, nil
}

// VerifyStateless validates the challenge token without mutating SpentNonceStore.
func (m *Manager) VerifyStateless(
	challengeID string,
	nonceB64 string,
	expectedPurpose Purpose,
	expectedProvider verdict.Provider,
	expectedKeyID string,
) (*TokenPayload, error) {
	parts := strings.Split(challengeID, ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return nil, ErrInvalidChallenge
	}

	providedSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidChallenge
	}
	expectedSig := m.sign("v1." + parts[1])
	if !hmac.Equal(providedSig, expectedSig) {
		return nil, ErrInvalidChallenge
	}

	rawJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidChallenge
	}
	var payload TokenPayload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return nil, ErrInvalidChallenge
	}

	nowUnix := m.now().UTC().Unix()
	if payload.ExpiresAt <= nowUnix {
		return nil, ErrExpiredChallenge
	}
	if payload.Purpose != expectedPurpose {
		return nil, fmt.Errorf("%w: purpose mismatch", ErrBindingMismatch)
	}
	if payload.Provider != expectedProvider {
		return nil, fmt.Errorf("%w: provider mismatch", ErrBindingMismatch)
	}
	if expectedPurpose == PurposeAssert && expectedProvider.IsKeyBased() {
		if subtle.ConstantTimeCompare([]byte(payload.KeyID), []byte(expectedKeyID)) != 1 {
			return nil, fmt.Errorf("%w: key_id mismatch", ErrBindingMismatch)
		}
	}

	if nonceB64 != "" {
		nonceSum := sha256.Sum256([]byte(nonceB64))
		actualHash := hex.EncodeToString(nonceSum[:])
		if subtle.ConstantTimeCompare([]byte(payload.NonceHash), []byte(actualHash)) != 1 {
			return nil, fmt.Errorf("%w: nonce mismatch", ErrBindingMismatch)
		}
	}

	return &payload, nil
}

func (m *Manager) sign(msg string) []byte {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}
