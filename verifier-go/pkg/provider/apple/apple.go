// Package apple implements Apple App Attest (DCAppAttestService) server-side
// CBOR attestation, X.509 certificate chain, PKCS#7/CMS receipt, and Mode A
// assertion verification.
package apple

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

const (
	// MaxCBORBytes caps attestation/assertion CBOR payloads against DoS.
	MaxCBORBytes = 64 * 1024

	// DefaultChurnDegradedThreshold flags devices with >5 keys in 30 days as DEGRADED.
	DefaultChurnDegradedThreshold = 5
	// DefaultChurnSuspiciousThreshold flags devices with >20 keys in 30 days as SUSPICIOUS.
	DefaultChurnSuspiciousThreshold = 20
)

var (
	// OIDAppAttestNonce is Apple's leaf certificate extension carrying the attestation nonce.
	OIDAppAttestNonce = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}

	aaguidProduction = [16]byte{'a', 'p', 'p', 'a', 't', 't', 'e', 's', 't', 0, 0, 0, 0, 0, 0, 0}
	aaguidSandbox    = [16]byte{'a', 'p', 'p', 'a', 't', 't', 'e', 's', 't', 'd', 'e', 'v', 'e', 'l', 'o', 'p'}

	ErrInvalidAttestation = errors.New("invalid apple app attest attestation")
	ErrInvalidAssertion   = errors.New("invalid apple app attest assertion")
	ErrInvalidReceipt     = errors.New("invalid apple app attest receipt")
)

// Config configures the Apple App Attest verifier.
type Config struct {
	// AllowedAppIDs maps permitted "<TEAM_ID>.<BUNDLE_ID>" values.
	AllowedAppIDs []string
	// AttestRootPool is the trusted Apple App Attest Root CA pool.
	AttestRootPool *x509.CertPool
	// ReceiptRootPool is the trusted Apple App Attest Receipt Root CA pool.
	// If nil, falls back to AttestRootPool.
	ReceiptRootPool *x509.CertPool
	// RequireReceiptVerification enforces PKCS#7/CMS receipt signature & key binding
	// during /v1/attest (defaults to true via NewVerifier).
	RequireReceiptVerification *bool
	// ChurnDegradedThreshold triggers ELEVATED_KEY_CHURN (default 5).
	ChurnDegradedThreshold int
	// ChurnSuspiciousThreshold triggers HIGH_KEY_CHURN (default 20).
	ChurnSuspiciousThreshold int
	// Now overrides clock for deterministic tests.
	Now func() time.Time
}

// Verifier verifies Apple App Attest attestations, assertions, and CMS receipts.
type Verifier struct {
	cfg     Config
	decMode cbor.DecMode
	appMap  map[string][32]byte
}

// AttestEvidence is the JSON evidence payload sent to POST /v1/attest for ios_app_attest.
type AttestEvidence struct {
	KeyID             string `json:"key_id"`
	AttestationObject string `json:"attestation_object"`
}

// AttestResult holds the verified key record and TrustVerdict produced by VerifyAttestation.
type AttestResult struct {
	Key     *store.DeviceKey
	Verdict *verdict.TrustVerdict
}

// NewVerifier creates an Apple App Attest verifier with strict CBOR limits.
func NewVerifier(cfg Config) (*Verifier, error) {
	if len(cfg.AllowedAppIDs) == 0 {
		return nil, errors.New("apple verifier requires at least one allowed app_id")
	}
	customAttestPool := cfg.AttestRootPool != nil
	if cfg.AttestRootPool == nil {
		pool, err := DefaultAttestRootPool()
		if err != nil {
			return nil, fmt.Errorf("load default apple attest root pool: %w", err)
		}
		cfg.AttestRootPool = pool
	}
	if cfg.ReceiptRootPool == nil {
		if customAttestPool {
			cfg.ReceiptRootPool = cfg.AttestRootPool
		} else {
			pool, err := DefaultReceiptRootPool()
			if err != nil {
				return nil, fmt.Errorf("load default apple receipt root pool: %w", err)
			}
			cfg.ReceiptRootPool = pool
		}
	}
	if cfg.RequireReceiptVerification == nil {
		t := true
		cfg.RequireReceiptVerification = &t
	}
	if cfg.ChurnDegradedThreshold <= 0 {
		cfg.ChurnDegradedThreshold = DefaultChurnDegradedThreshold
	}
	if cfg.ChurnSuspiciousThreshold <= 0 {
		cfg.ChurnSuspiciousThreshold = DefaultChurnSuspiciousThreshold
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	decMode, err := cbor.DecOptions{
		MaxArrayElements: 64,
		MaxMapPairs:      64,
		MaxNestedLevels:  8,
		IndefLength:      cbor.IndefLengthForbidden,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
	}.DecMode()
	if err != nil {
		return nil, fmt.Errorf("init cbor decoder: %w", err)
	}

	appMap := make(map[string][32]byte, len(cfg.AllowedAppIDs))
	for _, id := range cfg.AllowedAppIDs {
		appMap[id] = sha256.Sum256([]byte(id))
	}

	return &Verifier{
		cfg:     cfg,
		decMode: decMode,
		appMap:  appMap,
	}, nil
}

type cborAttestationObject struct {
	Format  string            `cbor:"fmt"`
	AttStmt cborAttestStmt    `cbor:"attStmt"`
	AuthData []byte           `cbor:"authData"`
}

type cborAttestStmt struct {
	X5C     [][]byte `cbor:"x5c"`
	Receipt []byte   `cbor:"receipt"`
}

type cborAssertionObject struct {
	Signature         []byte `cbor:"signature"`
	AuthenticatorData []byte `cbor:"authenticatorData"`
}

type appleNonceExtension struct {
	Nonce []byte `asn1:"explicit,tag:1"`
}

// VerifyAttestation validates an Apple App Attest CBOR attestation object, X.509 chain,
// nonce extension, RP ID hash, AAGUID environment, and PKCS#7/CMS receipt binding.
func (v *Verifier) VerifyAttestation(_ context.Context, appID string, clientDataHash [32]byte, rawEvidence json.RawMessage) (*AttestResult, error) {
	expectedRPIDHash, ok := v.appMap[appID]
	if !ok {
		return nil, fmt.Errorf("%w: app_id %q not in allowlist", ErrInvalidAttestation, appID)
	}

	var ev AttestEvidence
	if err := json.Unmarshal(rawEvidence, &ev); err != nil {
		return nil, fmt.Errorf("%w: unmarshal evidence: %v", ErrInvalidAttestation, err)
	}
	if ev.KeyID == "" || ev.AttestationObject == "" {
		return nil, fmt.Errorf("%w: missing key_id or attestation_object", ErrInvalidAttestation)
	}

	keyIDBytes, err := base64.RawURLEncoding.DecodeString(ev.KeyID)
	if err != nil || len(keyIDBytes) != 32 {
		return nil, fmt.Errorf("%w: key_id must be 32-byte base64url", ErrInvalidAttestation)
	}

	cborBytes, err := base64.RawURLEncoding.DecodeString(ev.AttestationObject)
	if err != nil || len(cborBytes) == 0 || len(cborBytes) > MaxCBORBytes {
		return nil, fmt.Errorf("%w: invalid attestation_object encoding or size", ErrInvalidAttestation)
	}

	var obj cborAttestationObject
	if err := v.decMode.Unmarshal(cborBytes, &obj); err != nil {
		return nil, fmt.Errorf("%w: cbor decode: %v", ErrInvalidAttestation, err)
	}
	if obj.Format != "apple-appattest" {
		return nil, fmt.Errorf("%w: unexpected fmt %q", ErrInvalidAttestation, obj.Format)
	}
	if len(obj.AttStmt.X5C) < 2 {
		return nil, fmt.Errorf("%w: x5c chain must have at least 2 certificates", ErrInvalidAttestation)
	}

	// 1. Parse and verify X.509 certificate chain against Apple App Attest Root CA.
	leaf, err := x509.ParseCertificate(obj.AttStmt.X5C[0])
	if err != nil {
		return nil, fmt.Errorf("%w: parse leaf cert: %v", ErrInvalidAttestation, err)
	}
	intermediates := x509.NewCertPool()
	for _, rawCert := range obj.AttStmt.X5C[1:] {
		cert, err := x509.ParseCertificate(rawCert)
		if err != nil {
			return nil, fmt.Errorf("%w: parse intermediate cert: %v", ErrInvalidAttestation, err)
		}
		intermediates.AddCert(cert)
	}
	now := v.cfg.Now().UTC()
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.cfg.AttestRootPool,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("%w: x5c chain verify: %v", ErrInvalidAttestation, err)
	}

	leafPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || leafPub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: leaf key must be ECDSA P-256", ErrInvalidAttestation)
	}

	// 2. Verify nonce extension OID 1.2.840.113635.100.8.2 strictly (no trailing bytes).
	expectedNonce := computeCompositeNonce(obj.AuthData, clientDataHash)
	certNonce, err := extractAppleNonceExtension(leaf)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttestation, err)
	}
	if subtle.ConstantTimeCompare(certNonce, expectedNonce[:]) != 1 {
		return nil, fmt.Errorf("%w: nonce extension mismatch", ErrInvalidAttestation)
	}

	// 3. Verify key_id == SHA256(uncompressed X9.62 public key).
	uncompressedPub := elliptic.Marshal(elliptic.P256(), leafPub.X, leafPub.Y)
	pubHash := sha256.Sum256(uncompressedPub)
	if subtle.ConstantTimeCompare(pubHash[:], keyIDBytes) != 1 {
		return nil, fmt.Errorf("%w: key_id does not match leaf public key hash", ErrInvalidAttestation)
	}

	// 4. Parse and validate authenticatorData (minimum 37 + 16 + 2 + 32 = 87 bytes).
	if len(obj.AuthData) < 87 {
		return nil, fmt.Errorf("%w: authData too short (%d bytes)", ErrInvalidAttestation, len(obj.AuthData))
	}
	rpIDHash := obj.AuthData[0:32]
	flags := obj.AuthData[32]
	signCount := binary.BigEndian.Uint32(obj.AuthData[33:37])
	aaguid := obj.AuthData[37:53]
	credIDLen := binary.BigEndian.Uint16(obj.AuthData[53:55])

	if subtle.ConstantTimeCompare(rpIDHash, expectedRPIDHash[:]) != 1 {
		return nil, fmt.Errorf("%w: rpIdHash mismatch", ErrInvalidAttestation)
	}
	// Require AT flag (0x40) on attestation authData.
	if (flags & 0x40) == 0 {
		return nil, fmt.Errorf("%w: authData missing AT flag", ErrInvalidAttestation)
	}
	if signCount != 0 {
		return nil, fmt.Errorf("%w: initial attestation signCount must be 0, got %d", ErrInvalidAttestation, signCount)
	}
	if credIDLen != 32 || len(obj.AuthData) < 55+int(credIDLen) {
		return nil, fmt.Errorf("%w: credentialIdLength must be 32, got %d", ErrInvalidAttestation, credIDLen)
	}
	credID := obj.AuthData[55 : 55+32]
	if subtle.ConstantTimeCompare(credID, keyIDBytes) != 1 {
		return nil, fmt.Errorf("%w: credentialId does not match key_id", ErrInvalidAttestation)
	}

	// 5. Derive environment exclusively from AAGUID.
	var env verdict.Environment
	switch {
	case subtle.ConstantTimeCompare(aaguid, aaguidProduction[:]) == 1:
		env = verdict.EnvProduction
	case subtle.ConstantTimeCompare(aaguid, aaguidSandbox[:]) == 1:
		env = verdict.EnvSandbox
	default:
		return nil, fmt.Errorf("%w: unrecognized AAGUID %x", ErrInvalidAttestation, aaguid)
	}

	// 6. Verify PKCS#7/CMS receipt signature & binding to leaf public key, App ID, and environment.
	riskMetric := 0
	var nextRefresh time.Time
	if *v.cfg.RequireReceiptVerification {
		if len(obj.AttStmt.Receipt) == 0 {
			return nil, fmt.Errorf("%w: missing attStmt.receipt", ErrInvalidReceipt)
		}
		parsedReceipt, err := v.VerifyReceiptCMS(obj.AttStmt.Receipt, appID, leafPub, env)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidReceipt, err)
		}
		riskMetric = parsedReceipt.RiskMetric
		nextRefresh = now.Add(24 * time.Hour)
	}

	pubPKIX, err := x509.MarshalPKIXPublicKey(leafPub)
	if err != nil {
		return nil, fmt.Errorf("marshal leaf public key: %w", err)
	}

	devKey := &store.DeviceKey{
		KeyID:                ev.KeyID,
		Provider:             verdict.ProviderIOSAppAttest,
		AppID:                appID,
		Environment:          env,
		PublicKeyPKIX:        pubPKIX,
		SecurityLevel:        verdict.SecurityLevelSecureEnclave,
		SignCount:            0,
		SeenBitmap:           0,
		ReceiptCMS:           bytes.Clone(obj.AttStmt.Receipt),
		RiskMetric:           riskMetric,
		ReceiptNextRefreshAt: nextRefresh,
		CreatedAt:            now,
		UpdatedAt:            now,
	}

	tv := v.buildVerdict(devKey, now)
	return &AttestResult{
		Key:     devKey,
		Verdict: tv,
	}, nil
}

// VerifyAssertion validates an iOS Mode A CBOR assertion against a stored DeviceKey.
// ECDSA signature verification strictly precedes counter validation to prevent 0xFFFFFFFF bricking.
// Returns the extracted signCount (always >= 1) and the evaluated TrustVerdict.
func (v *Verifier) VerifyAssertion(devKey *store.DeviceKey, requestHash [32]byte, proofB64URL string) (uint32, *verdict.TrustVerdict, error) {
	if devKey == nil || devKey.Provider != verdict.ProviderIOSAppAttest {
		return 0, nil, fmt.Errorf("%w: invalid stored key", ErrInvalidAssertion)
	}
	expectedRPIDHash, ok := v.appMap[devKey.AppID]
	if !ok {
		return 0, nil, fmt.Errorf("%w: stored key app_id not allowed", ErrInvalidAssertion)
	}

	cborBytes, err := base64.RawURLEncoding.DecodeString(proofB64URL)
	if err != nil || len(cborBytes) == 0 || len(cborBytes) > MaxCBORBytes {
		return 0, nil, fmt.Errorf("%w: invalid assertion encoding or size", ErrInvalidAssertion)
	}

	var obj cborAssertionObject
	if err := v.decMode.Unmarshal(cborBytes, &obj); err != nil {
		return 0, nil, fmt.Errorf("%w: cbor decode: %v", ErrInvalidAssertion, err)
	}
	// Exact 37-byte authenticatorData (32B rpIdHash + 1B flags + 4B signCount), no trailing extensions.
	if len(obj.AuthenticatorData) != 37 {
		return 0, nil, fmt.Errorf("%w: authenticatorData must be exactly 37 bytes, got %d", ErrInvalidAssertion, len(obj.AuthenticatorData))
	}

	rpIDHash := obj.AuthenticatorData[0:32]
	if subtle.ConstantTimeCompare(rpIDHash, expectedRPIDHash[:]) != 1 {
		return 0, nil, fmt.Errorf("%w: rpIdHash mismatch", ErrInvalidAssertion)
	}

	pubAny, err := x509.ParsePKIXPublicKey(devKey.PublicKeyPKIX)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: parse stored public key: %v", ErrInvalidAssertion, err)
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return 0, nil, fmt.Errorf("%w: stored key is not ECDSA", ErrInvalidAssertion)
	}

	// Verify ECDSA signature BEFORE inspecting/updating signCount.
	nonce := computeCompositeNonce(obj.AuthenticatorData, requestHash)
	if !ecdsa.VerifyASN1(pub, nonce[:], obj.Signature) {
		return 0, nil, fmt.Errorf("%w: ECDSA signature verification failed", ErrInvalidAssertion)
	}

	signCount := binary.BigEndian.Uint32(obj.AuthenticatorData[33:37])
	if signCount < 1 {
		return 0, nil, fmt.Errorf("%w: assertion signCount must be >= 1", ErrInvalidAssertion)
	}

	now := v.cfg.Now().UTC()
	return signCount, v.buildVerdict(devKey, now), nil
}

func (v *Verifier) buildVerdict(devKey *store.DeviceKey, now time.Time) *verdict.TrustVerdict {
	tv := &verdict.TrustVerdict{
		Tier:            verdict.TierVerified,
		Provider:        verdict.ProviderIOSAppAttest,
		Environment:     devKey.Environment,
		KeyID:           devKey.KeyID,
		AppID:           devKey.AppID,
		HardwareBacked:  true,
		SecurityLevel:   verdict.SecurityLevelSecureEnclave,
		AppIntegrity:    verdict.AppIntegrityVerified,
		DeviceIntegrity: verdict.DeviceIntegrityStrong,
		ReasonCodes:     []string{},
		VerifiedAt:      now,
	}
	if devKey.Environment == verdict.EnvSandbox {
		tv.AddReason("SANDBOX_ENVIRONMENT")
	}
	if devKey.RiskMetric > v.cfg.ChurnSuspiciousThreshold {
		tv.Tier = verdict.TierSuspicious
		tv.DeviceIntegrity = verdict.DeviceIntegrityCompromised
		tv.AddReason("HIGH_KEY_CHURN")
	} else if devKey.RiskMetric > v.cfg.ChurnDegradedThreshold {
		tv.Tier = verdict.TierDegraded
		tv.AddReason("ELEVATED_KEY_CHURN")
	}
	tv.ActionHint = verdict.DefaultActionHint(tv.Tier)
	return tv
}

func computeCompositeNonce(authData []byte, clientDataHash [32]byte) [32]byte {
	h := sha256.New()
	h.Write(authData)
	h.Write(clientDataHash[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func extractAppleNonceExtension(leaf *x509.Certificate) ([]byte, error) {
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(OIDAppAttestNonce) {
			var seq appleNonceExtension
			rest, err := asn1.Unmarshal(ext.Value, &seq)
			if err != nil {
				return nil, fmt.Errorf("parse apple nonce extension: %w", err)
			}
			if len(rest) != 0 {
				return nil, errors.New("trailing bytes in apple nonce extension")
			}
			if len(seq.Nonce) != 32 {
				return nil, fmt.Errorf("apple nonce length must be 32, got %d", len(seq.Nonce))
			}
			return seq.Nonce, nil
		}
	}
	return nil, errors.New("missing apple nonce extension OID 1.2.840.113635.100.8.2")
}

// InspectAttestation decodes an Apple App Attest CBOR object for CLI diagnostics (`attestkit inspect`).
func InspectAttestation(rawCBOR []byte) (map[string]any, error) {
	decMode, err := cbor.DecOptions{
		MaxArrayElements: 64,
		MaxMapPairs:      64,
		MaxNestedLevels:  8,
		IndefLength:      cbor.IndefLengthForbidden,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
	}.DecMode()
	if err != nil {
		return nil, err
	}
	var obj cborAttestationObject
	if err := decMode.Unmarshal(rawCBOR, &obj); err != nil {
		return nil, err
	}
	out := map[string]any{
		"format":          obj.Format,
		"x5c_cert_count":  len(obj.AttStmt.X5C),
		"receipt_bytes":   len(obj.AttStmt.Receipt),
		"auth_data_bytes": len(obj.AuthData),
	}
	if len(obj.AuthData) >= 55 {
		out["rp_id_hash_hex"] = fmt.Sprintf("%x", obj.AuthData[0:32])
		out["flags"] = fmt.Sprintf("0x%02x", obj.AuthData[32])
		out["sign_count"] = binary.BigEndian.Uint32(obj.AuthData[33:37])
		out["aaguid_raw"] = string(bytes.TrimRight(obj.AuthData[37:53], "\x00"))
	}
	if len(obj.AttStmt.X5C) > 0 {
		if leaf, err := x509.ParseCertificate(obj.AttStmt.X5C[0]); err == nil {
			out["leaf_subject"] = leaf.Subject.String()
			out["leaf_not_before"] = leaf.NotBefore
			out["leaf_not_after"] = leaf.NotAfter
			if nonce, err := extractAppleNonceExtension(leaf); err == nil {
				out["leaf_nonce_hex"] = fmt.Sprintf("%x", nonce)
			}
		}
	}
	return out, nil
}
