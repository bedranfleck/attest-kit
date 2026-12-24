//go:build attestkit_mock

// Package mock provides a compile-time gated mock attestation provider for local
// quickstarts, simulator development, and CI pipelines.
// It is ONLY compiled when building with `-tags attestkit_mock` and NEVER emits
// environment="production".
package mock

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

// Enabled reports whether the binary was built with -tags attestkit_mock.
const Enabled = true

// ErrMockDisabled is returned when mock provider is invoked in a production build.
var ErrMockDisabled = errors.New("mock provider disabled in non-mock builds")

// AttestEvidence is sent to /v1/attest when provider == "mock".
type AttestEvidence struct {
	KeyID         string       `json:"key_id"`
	PublicKeyPEM  string       `json:"public_key_pem"`
	SimulatedTier verdict.Tier `json:"simulated_tier,omitempty"`
}

// Verifier verifies deterministic mock ECDSA P-256 attestations and Mode A proofs.
type Verifier struct {
	Now func() time.Time
}

// New creates a mock verifier (only succeeds in -tags attestkit_mock builds).
func New() (*Verifier, error) {
	return &Verifier{Now: time.Now}, nil
}

// VerifyAttestation registers a mock P-256 key and always tags environment="mock".
func (v *Verifier) VerifyAttestation(appID string, rawEvidence json.RawMessage) (*store.DeviceKey, *verdict.TrustVerdict, error) {
	var ev AttestEvidence
	if err := json.Unmarshal(rawEvidence, &ev); err != nil {
		return nil, nil, fmt.Errorf("invalid mock evidence: %w", err)
	}
	block, _ := pem.Decode([]byte(ev.PublicKeyPEM))
	if block == nil {
		return nil, nil, errors.New("mock evidence missing valid public_key_pem")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse mock public key: %w", err)
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, nil, errors.New("mock public key must be ECDSA P-256")
	}

	pkixBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	keyID := ev.KeyID
	if keyID == "" {
		sum := sha256.Sum256(pkixBytes)
		keyID = base64.RawURLEncoding.EncodeToString(sum[:])
	}

	tier := ev.SimulatedTier
	if tier == "" {
		tier = verdict.TierVerified
	}
	now := v.Now().UTC()

	devKey := &store.DeviceKey{
		KeyID:         keyID,
		Provider:      verdict.ProviderMock,
		AppID:         appID,
		Environment:   verdict.EnvMock, // NEVER production
		PublicKeyPKIX: pkixBytes,
		SecurityLevel: verdict.SecurityLevelSoftware,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	tv := &verdict.TrustVerdict{
		Tier:            tier,
		Provider:        verdict.ProviderMock,
		Environment:     verdict.EnvMock, // NEVER production
		KeyID:           keyID,
		AppID:           appID,
		HardwareBacked:  false,
		SecurityLevel:   verdict.SecurityLevelSoftware,
		AppIntegrity:    verdict.AppIntegrityVerified,
		DeviceIntegrity: verdict.DeviceIntegrityStrong,
		ReasonCodes:     []string{"MOCK_PROVIDER"},
		ActionHint:      verdict.DefaultActionHint(tier),
		VerifiedAt:      now,
	}
	return devKey, tv, nil
}

// VerifyAssertion verifies a mock ASN.1 DER ECDSA signature over UTF8(canonicalString).
func (v *Verifier) VerifyAssertion(devKey *store.DeviceKey, canonicalString, proofB64URL string) (*verdict.TrustVerdict, error) {
	if devKey == nil || devKey.Provider != verdict.ProviderMock {
		return nil, errors.New("invalid mock stored key")
	}
	sigDER, err := base64.RawURLEncoding.DecodeString(proofB64URL)
	if err != nil {
		return nil, errors.New("invalid mock proof encoding")
	}
	pubAny, err := x509.ParsePKIXPublicKey(devKey.PublicKeyPKIX)
	if err != nil {
		return nil, err
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("mock key is not ECDSA")
	}
	digest := sha256.Sum256([]byte(canonicalString))
	if !ecdsa.VerifyASN1(pub, digest[:], sigDER) {
		return nil, errors.New("mock ECDSA signature verification failed")
	}

	now := v.Now().UTC()
	return &verdict.TrustVerdict{
		Tier:            verdict.TierVerified,
		Provider:        verdict.ProviderMock,
		Environment:     verdict.EnvMock,
		KeyID:           devKey.KeyID,
		AppID:           devKey.AppID,
		HardwareBacked:  false,
		SecurityLevel:   verdict.SecurityLevelSoftware,
		AppIntegrity:    verdict.AppIntegrityVerified,
		DeviceIntegrity: verdict.DeviceIntegrityStrong,
		ReasonCodes:     []string{"MOCK_PROVIDER"},
		ActionHint:      verdict.ActionAllow,
		VerifiedAt:      now,
	}, nil
}
