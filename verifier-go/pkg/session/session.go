// Package session implements Mode B stateless ES256 (ECDSA P-256) session JWTs,
// JWKS publishing with 3-phase key rotation, and signed verdict tokens for
// zero-trust sidecar/proxy header forwarding.
package session

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

const (
	// TokenType is the explicit JWT typ header preventing confusion with user auth JWTs.
	TokenType = "attestkit+jwt"
	// VerdictTokenType is the explicit JWT typ header for signed proxy/ext_authz verdict tokens.
	VerdictTokenType = "attestkit-verdict+jwt"
	// DefaultTTL is the default Mode B session lifetime (15 minutes).
	DefaultTTL = 15 * time.Minute
	// MaxTTL caps Mode B session lifetime (60 minutes).
	MaxTTL = 60 * time.Minute
)

var (
	ErrInvalidToken     = errors.New("invalid session token")
	ErrExpiredToken     = errors.New("session token expired")
	ErrUnknownKeyID     = errors.New("unknown signing key id")
	ErrAudienceMismatch = errors.New("session token audience mismatch")
)

// SigningKey pairs a key identifier (kid) with an ECDSA P-256 private key.
type SigningKey struct {
	KID        string
	PrivateKey *ecdsa.PrivateKey
}

// PublicKeyEntry pairs a kid with an ECDSA P-256 public key for verification/JWKS.
type PublicKeyEntry struct {
	KID       string
	PublicKey *ecdsa.PublicKey
}

// Claims are the normative Mode B session JWT claims.
type Claims struct {
	Issuer      string              `json:"iss"`
	Audience    string              `json:"aud"`
	Subject     string              `json:"sub"`
	IssuedAt    int64               `json:"iat"`
	ExpiresAt   int64               `json:"exp"`
	JWTID       string              `json:"jti"`
	AppID       string              `json:"ak_app_id"`
	Provider    verdict.Provider    `json:"ak_provider"`
	Tier        verdict.Tier        `json:"ak_tier"`
	Environment verdict.Environment `json:"ak_env"`
	Reasons     []string            `json:"ak_reasons,omitempty"`
}

// JWKS represents a JSON Web Key Set containing ES256 public keys.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWK is a single EC P-256 JSON Web Key.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
	// Forbidden header injection parameters — explicitly parsed so we reject if present.
	JWK json.RawMessage `json:"jwk,omitempty"`
	JKU string          `json:"jku,omitempty"`
	X5U string          `json:"x5u,omitempty"`
}

// Manager issues and verifies ES256 session JWTs and serves JWKS with rotation support.
type Manager struct {
	mu       sync.RWMutex
	issuer   string
	audience string
	ttl      time.Duration
	active   SigningKey
	verify   map[string]*ecdsa.PublicKey
	now      func() time.Time
}

// Config configures a session Manager.
type Config struct {
	Issuer     string
	Audience   string
	TTL        time.Duration
	ActiveKey  SigningKey
	VerifyKeys []PublicKeyEntry // Additional retained public keys for 3-phase rotation
}

// NewManager creates an ES256 session manager. Production deployments MUST supply
// a persistent ActiveKey rather than generating ephemeral keys per replica.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("session issuer is required")
	}
	if cfg.Audience == "" {
		return nil, errors.New("session audience is required")
	}
	if cfg.ActiveKey.KID == "" || cfg.ActiveKey.PrivateKey == nil {
		return nil, errors.New("active ES256 signing key and kid are required")
	}
	if cfg.ActiveKey.PrivateKey.Curve != elliptic.P256() {
		return nil, errors.New("active signing key must use ECDSA P-256 (ES256)")
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}

	verifyMap := make(map[string]*ecdsa.PublicKey, len(cfg.VerifyKeys)+1)
	verifyMap[cfg.ActiveKey.KID] = &cfg.ActiveKey.PrivateKey.PublicKey
	for _, k := range cfg.VerifyKeys {
		if k.KID != "" && k.PublicKey != nil && k.PublicKey.Curve == elliptic.P256() {
			verifyMap[k.KID] = k.PublicKey
		}
	}

	return &Manager{
		issuer:   cfg.Issuer,
		audience: cfg.Audience,
		ttl:      ttl,
		active:   cfg.ActiveKey,
		verify:   verifyMap,
		now:      time.Now,
	}, nil
}

// GenerateDevKey generates an ephemeral P-256 key strictly for tests and local dev.
func GenerateDevKey(kid string) (SigningKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return SigningKey{}, err
	}
	if kid == "" {
		kid = "dev-es256-1"
	}
	return SigningKey{KID: kid, PrivateKey: priv}, nil
}

// ParseECPrivateKeyPEM parses a SEC 1 or PKCS#8 PEM-encoded P-256 private key.
func ParseECPrivateKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		if key.Curve != elliptic.P256() {
			return nil, errors.New("EC key must use P-256")
		}
		return key, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	ecKey, ok := anyKey.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		return nil, errors.New("PKCS#8 key must be ECDSA P-256")
	}
	return ecKey, nil
}

// RotateKey atomically swaps the active signing key while retaining previous public keys.
func (m *Manager) RotateKey(next SigningKey, retainPublic []PublicKeyEntry) error {
	if next.KID == "" || next.PrivateKey == nil || next.PrivateKey.Curve != elliptic.P256() {
		return errors.New("new signing key must be non-nil ECDSA P-256 with kid")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.active = next
	if m.verify == nil {
		m.verify = make(map[string]*ecdsa.PublicKey)
	}
	m.verify[next.KID] = &next.PrivateKey.PublicKey
	for _, k := range retainPublic {
		if k.KID != "" && k.PublicKey != nil && k.PublicKey.Curve == elliptic.P256() {
			m.verify[k.KID] = k.PublicKey
		}
	}
	return nil
}

// Issue mints a signed Mode B ES256 session JWT from a verified TrustVerdict.
func (m *Manager) Issue(v *verdict.TrustVerdict) (token string, expiresAt time.Time, err error) {
	if v == nil {
		return "", time.Time{}, errors.New("verdict is required")
	}
	var jtiBytes [16]byte
	if _, err := rand.Read(jtiBytes[:]); err != nil {
		return "", time.Time{}, err
	}
	sub := v.KeyID
	if sub == "" {
		sub = "ephemeral:" + base64.RawURLEncoding.EncodeToString(jtiBytes[:8])
	}
	now := m.now().UTC()
	exp := now.Add(m.ttl)

	claims := Claims{
		Issuer:      m.issuer,
		Audience:    m.audience,
		Subject:     sub,
		IssuedAt:    now.Unix(),
		ExpiresAt:   exp.Unix(),
		JWTID:       base64.RawURLEncoding.EncodeToString(jtiBytes[:]),
		AppID:       v.AppID,
		Provider:    v.Provider,
		Tier:        v.Tier,
		Environment: v.Environment,
		Reasons:     v.ReasonCodes,
	}

	tok, err := m.signJWT(TokenType, claims)
	if err != nil {
		return "", time.Time{}, err
	}
	return tok, exp, nil
}

// Verify validates a Mode B ES256 session JWT and converts its claims into a TrustVerdict.
func (m *Manager) Verify(tokenStr string) (*Claims, *verdict.TrustVerdict, error) {
	var claims Claims
	if err := m.verifyJWT(tokenStr, TokenType, &claims); err != nil {
		return nil, nil, err
	}
	nowUnix := m.now().UTC().Unix()
	if claims.ExpiresAt <= nowUnix {
		return nil, nil, ErrExpiredToken
	}
	if claims.Issuer != m.issuer {
		return nil, nil, fmt.Errorf("%w: issuer mismatch", ErrInvalidToken)
	}
	if claims.Audience != m.audience {
		return nil, nil, ErrAudienceMismatch
	}
	if !claims.Provider.Valid() {
		return nil, nil, fmt.Errorf("%w: invalid provider claim", ErrInvalidToken)
	}

	reasons := claims.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	tv := &verdict.TrustVerdict{
		Tier:            claims.Tier,
		Provider:        claims.Provider,
		Environment:     claims.Environment,
		KeyID:           claims.Subject,
		AppID:           claims.AppID,
		HardwareBacked:  claims.Tier == verdict.TierVerified || claims.Tier == verdict.TierDegraded,
		AppIntegrity:    verdict.AppIntegrityVerified,
		DeviceIntegrity: verdict.DeviceIntegrityDevice,
		ReasonCodes:     reasons,
		ActionHint:      verdict.DefaultActionHint(claims.Tier),
		VerifiedAt:      m.now().UTC(),
	}
	if claims.Tier == verdict.TierVerified {
		tv.DeviceIntegrity = verdict.DeviceIntegrityStrong
	}
	return &claims, tv, nil
}

// SignVerdictToken mints a short-lived (60s) ES256-signed verdict token for zero-trust
// proxy/Envoy header forwarding (X-Attest-Verdict-Token).
func (m *Manager) SignVerdictToken(v *verdict.TrustVerdict) (string, error) {
	now := m.now().UTC()
	payload := struct {
		Issuer    string                `json:"iss"`
		Audience  string                `json:"aud"`
		IssuedAt  int64                 `json:"iat"`
		ExpiresAt int64                 `json:"exp"`
		Verdict   *verdict.TrustVerdict `json:"verdict"`
	}{
		Issuer:    m.issuer,
		Audience:  m.audience,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(60 * time.Second).Unix(),
		Verdict:   v,
	}
	return m.signJWT(VerdictTokenType, payload)
}

// VerifyVerdictToken verifies a signed X-Attest-Verdict-Token header.
func (m *Manager) VerifyVerdictToken(tokenStr string) (*verdict.TrustVerdict, error) {
	var payload struct {
		Issuer    string                `json:"iss"`
		Audience  string                `json:"aud"`
		IssuedAt  int64                 `json:"iat"`
		ExpiresAt int64                 `json:"exp"`
		Verdict   *verdict.TrustVerdict `json:"verdict"`
	}
	if err := m.verifyJWT(tokenStr, VerdictTokenType, &payload); err != nil {
		return nil, err
	}
	if payload.ExpiresAt <= m.now().UTC().Unix() {
		return nil, ErrExpiredToken
	}
	if payload.Issuer != m.issuer || payload.Audience != m.audience {
		return nil, ErrAudienceMismatch
	}
	if payload.Verdict == nil {
		return nil, ErrInvalidToken
	}
	return payload.Verdict, nil
}

// JWKSJSON returns the public ES256 JWKS JSON payload and a stable ETag.
func (m *Manager) JWKSJSON() ([]byte, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	doc := JWKS{Keys: make([]JWK, 0, len(m.verify))}
	for kid, pub := range m.verify {
		xBytes := pad32(pub.X)
		yBytes := pad32(pub.Y)
		doc.Keys = append(doc.Keys, JWK{
			Kty: "EC",
			Crv: "P-256",
			Alg: "ES256",
			Use: "sig",
			Kid: kid,
			X:   base64.RawURLEncoding.EncodeToString(xBytes),
			Y:   base64.RawURLEncoding.EncodeToString(yBytes),
		})
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	return b, etag, nil
}

func (m *Manager) signJWT(typ string, payload any) (string, error) {
	m.mu.RLock()
	active := m.active
	m.mu.RUnlock()

	hdr := jwtHeader{
		Alg: "ES256",
		Typ: typ,
		Kid: active.KID,
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	digest := sha256.Sum256([]byte(signingInput))

	r, s, err := ecdsa.Sign(rand.Reader, active.PrivateKey, digest[:])
	if err != nil {
		return "", fmt.Errorf("es256 sign: %w", err)
	}
	// RFC 7518 Section 3.4: ES256 signature is 64-byte raw R || S (32 bytes each, big-endian).
	sig := make([]byte, 64)
	copy(sig[0:32], pad32(r))
	copy(sig[32:64], pad32(s))

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (m *Manager) verifyJWT(tokenStr, expectedTyp string, outPayload any) error {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return ErrInvalidToken
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ErrInvalidToken
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return ErrInvalidToken
	}
	if hdr.Alg != "ES256" || hdr.Typ != expectedTyp || hdr.Kid == "" {
		return fmt.Errorf("%w: unexpected alg/typ/kid", ErrInvalidToken)
	}
	// Explicitly reject JWK/JKU/X5U header injection attacks.
	if len(hdr.JWK) > 0 || hdr.JKU != "" || hdr.X5U != "" {
		return fmt.Errorf("%w: forbidden header parameter", ErrInvalidToken)
	}

	m.mu.RLock()
	pub, ok := m.verify[hdr.Kid]
	m.mu.RUnlock()
	if !ok {
		return ErrUnknownKeyID
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != 64 {
		return ErrInvalidToken
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return ErrInvalidToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ErrInvalidToken
	}
	if err := json.Unmarshal(payloadBytes, outPayload); err != nil {
		return ErrInvalidToken
	}
	return nil
}

func pad32(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}
