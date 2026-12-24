// Package verifier orchestrates AttestKit's challenge manager, ES256 session manager,
// split stores, attestation providers, policy enforcement, and observability hooks.
package verifier

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/challenge"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/androidkey"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/apple"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/mock"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/playintegrity"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/session"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

// MetricsObserver receives verification telemetry without coupling pkg/verifier to Prometheus.
type MetricsObserver interface {
	RecordVerification(provider verdict.Provider, mode verdict.Mode, tier verdict.Tier, reasons []string, route string, enforced bool)
	RecordCounterReject(provider verdict.Provider)
	RecordReattestRequired(provider verdict.Provider)
}

type noopMetrics struct{}

func (noopMetrics) RecordVerification(verdict.Provider, verdict.Mode, verdict.Tier, []string, string, bool) {
}
func (noopMetrics) RecordCounterReject(verdict.Provider)   {}
func (noopMetrics) RecordReattestRequired(verdict.Provider) {}

// Config wires together all components of the unified AttestKit verifier Engine.
type Config struct {
	Challenges    *challenge.Manager
	Sessions      *session.Manager
	Keys          store.DeviceKeyStore
	Apple         *apple.Verifier
	AndroidKey    *androidkey.Verifier
	PlayIntegrity *playintegrity.Verifier
	Mock          *mock.Verifier
	Logger        *slog.Logger
	Metrics       MetricsObserver
	// MaxSessionsPerKeyPerHour caps Mode B session refreshes per key_id (default 12).
	MaxSessionsPerKeyPerHour int
	// DefaultPlayPackageName is used on Mode A Play Integrity requests when app_id header is omitted.
	DefaultPlayPackageName string
	// AllowSandboxAtAttest allows sandbox/mock attestations at /v1/attest (route policies still gate data-plane use).
	AllowSandboxAtAttest bool
	Now                  func() time.Time
}

// Engine is the core AttestKit verification engine.
type Engine struct {
	cfg     Config
	rateMu  sync.Mutex
	rateMap map[string][]time.Time
}

// New creates a new AttestKit Engine.
func New(cfg Config) (*Engine, error) {
	if cfg.Challenges == nil {
		return nil, errors.New("verifier requires challenge.Manager")
	}
	if cfg.Keys == nil {
		return nil, errors.New("verifier requires DeviceKeyStore")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = noopMetrics{}
	}
	if cfg.MaxSessionsPerKeyPerHour <= 0 {
		cfg.MaxSessionsPerKeyPerHour = 12
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Engine{
		cfg:     cfg,
		rateMap: make(map[string][]time.Time),
	}, nil
}

// AttestRequest matches POST /v1/attest in spec/openapi.yaml.
type AttestRequest struct {
	Provider     verdict.Provider `json:"provider"`
	ChallengeID  string           `json:"challenge_id"`
	Nonce        string           `json:"nonce"`
	AppID        string           `json:"app_id"`
	IssueSession bool             `json:"issue_session"`
	Evidence     json.RawMessage  `json:"evidence"`
}

// AttestResponse matches POST /v1/attest response in spec/openapi.yaml.
type AttestResponse struct {
	KeyID            string                `json:"key_id,omitempty"`
	Verdict          *verdict.TrustVerdict `json:"verdict"`
	SessionToken     string                `json:"session_token,omitempty"`
	SessionExpiresAt int64                 `json:"session_expires_at,omitempty"`
}

// ErrorResult carries structured HTTP error metadata for control-plane & middleware responses.
type ErrorResult struct {
	Status          int
	Code            verdict.ErrorCode
	Message         string
	RemediationHint verdict.RemediationHint
	CorrelationID   string
	RetryAfterSec   int
}

func (e *ErrorResult) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// IssueChallenge creates a stateless HMAC-signed single-use challenge.
func (e *Engine) IssueChallenge(purpose challenge.Purpose, provider verdict.Provider, keyID string) (*challenge.IssuedChallenge, error) {
	return e.cfg.Challenges.Issue(purpose, provider, keyID)
}

// Attest verifies initial hardware attestation evidence, registers durable keys INSERT-only,
// and optionally mints a Mode B ES256 session JWT.
func (e *Engine) Attest(ctx context.Context, req AttestRequest) (*AttestResponse, *ErrorResult) {
	corrID := newCorrelationID()

	if !req.Provider.Valid() || req.ChallengeID == "" || req.Nonce == "" || req.AppID == "" {
		return nil, &ErrorResult{
			Status:        http.StatusBadRequest,
			Code:          verdict.ErrCodeInvalidProof,
			Message:       "provider, challenge_id, nonce, and app_id are required",
			CorrelationID: corrID,
		}
	}

	// Atomically consume the single-use attest challenge BEFORE calling providers/upstreams.
	if _, err := e.cfg.Challenges.VerifyAndConsume(ctx, req.ChallengeID, req.Nonce, challenge.PurposeAttest, req.Provider, ""); err != nil {
		return nil, mapChallengeError(err, corrID)
	}

	attestHash, err := canonical.AttestClientDataHash(req.Nonce)
	if err != nil {
		return nil, &ErrorResult{
			Status:        http.StatusBadRequest,
			Code:          verdict.ErrCodeInvalidProof,
			Message:       err.Error(),
			CorrelationID: corrID,
		}
	}

	var (
		devKey *store.DeviceKey
		tv     *verdict.TrustVerdict
	)

	switch req.Provider {
	case verdict.ProviderIOSAppAttest:
		if e.cfg.Apple == nil {
			return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeProviderNotAllowed, Message: "ios_app_attest not configured", CorrelationID: corrID}
		}
		res, err := e.cfg.Apple.VerifyAttestation(ctx, req.AppID, attestHash, req.Evidence)
		if err != nil {
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
		}
		devKey, tv = res.Key, res.Verdict

	case verdict.ProviderAndroidKeyAttestation:
		if e.cfg.AndroidKey == nil {
			return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeProviderNotAllowed, Message: "android_key_attestation not configured", CorrelationID: corrID}
		}
		res, err := e.cfg.AndroidKey.VerifyAttestation(ctx, req.AppID, attestHash, req.Evidence)
		if err != nil {
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
		}
		devKey, tv = res.Key, res.Verdict

	case verdict.ProviderAndroidPlayIntegrity:
		if e.cfg.PlayIntegrity == nil {
			return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeProviderNotAllowed, Message: "android_play_integrity not configured", CorrelationID: corrID}
		}
		var ev playintegrity.AttestEvidence
		if err := json.Unmarshal(req.Evidence, &ev); err != nil || ev.IntegrityToken == "" {
			return nil, &ErrorResult{Status: http.StatusBadRequest, Code: verdict.ErrCodeInvalidProof, Message: "missing integrity_token", CorrelationID: corrID}
		}
		reqHashB64 := base64.RawURLEncoding.EncodeToString(attestHash[:])
		v, err := e.cfg.PlayIntegrity.VerifyToken(ctx, req.AppID, reqHashB64, ev.IntegrityToken)
		if err != nil {
			if errors.Is(err, playintegrity.ErrUpstreamUnavailable) {
				return nil, &ErrorResult{Status: http.StatusServiceUnavailable, Code: verdict.ErrCodeUpstreamUnavailable, Message: err.Error(), CorrelationID: corrID, RetryAfterSec: 5}
			}
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
		}
		tv = v

	case verdict.ProviderMock:
		if e.cfg.Mock == nil || !mock.Enabled {
			return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeProviderNotAllowed, Message: mock.ErrMockDisabled.Error(), CorrelationID: corrID}
		}
		k, v, err := e.cfg.Mock.VerifyAttestation(req.AppID, req.Evidence)
		if err != nil {
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
		}
		devKey, tv = k, v
	}

	tv.CorrelationID = corrID
	tv.Enforced = true

	if (tv.Environment == verdict.EnvSandbox || tv.Environment == verdict.EnvMock) && !e.cfg.AllowSandboxAtAttest {
		return nil, &ErrorResult{
			Status:        http.StatusForbidden,
			Code:          verdict.ErrCodeTierInsufficient,
			Message:       "sandbox/mock attestation disallowed by server configuration",
			CorrelationID: corrID,
		}
	}

	resp := &AttestResponse{Verdict: tv}
	if devKey != nil {
		if err := e.cfg.Keys.CreateKey(ctx, devKey); err != nil {
			if errors.Is(err, store.ErrKeyExists) {
				return nil, &ErrorResult{
					Status:        http.StatusConflict,
					Code:          verdict.ErrCodeKeyConflict,
					Message:       "key_id already registered",
					CorrelationID: corrID,
				}
			}
			return nil, &ErrorResult{Status: http.StatusInternalServerError, Code: verdict.ErrCodeUpstreamUnavailable, Message: "persist key failed", CorrelationID: corrID}
		}
		resp.KeyID = devKey.KeyID
	}

	if req.IssueSession && e.cfg.Sessions != nil && (tv.Tier == verdict.TierVerified || tv.Tier == verdict.TierDegraded) {
		tok, exp, err := e.cfg.Sessions.Issue(tv)
		if err == nil {
			resp.SessionToken = tok
			resp.SessionExpiresAt = exp.Unix()
		}
	}

	e.cfg.Logger.Info("attestkit.attest",
		"correlation_id", corrID,
		"provider", tv.Provider,
		"tier", tv.Tier,
		"env", tv.Environment,
		"reasons", tv.ReasonCodes,
	)
	return resp, nil
}

// RequestInput captures an incoming HTTP request to verify against a RoutePolicy.
type RequestInput struct {
	Method        string
	Host          string
	RawRequestURI string
	ContentType   string
	Authorization string
	RawBody       []byte
	Headers       http.Header
}

// VerifyResult contains the policy decision, TrustVerdict, and optional signed verdict token.
type VerifyResult struct {
	Allowed      bool
	Status       int
	ErrorCode    verdict.ErrorCode
	ErrorMessage string
	Verdict      *verdict.TrustVerdict
	VerdictToken string
	RetryAfter   int
}

// VerifyRequest verifies Mode A (proof) or Mode B (session) headers against route policy.
func (e *Engine) VerifyRequest(ctx context.Context, in RequestInput, route *verdict.RoutePolicy, rejectDotSegments bool) *VerifyResult {
	corrID := newCorrelationID()
	now := e.cfg.Now().UTC()

	if rejectDotSegments {
		if err := canonical.ValidateRequestPath(in.RawRequestURI); err != nil {
			return e.reject(route, verdict.Provider(""), route.Mode, verdict.TierInvalid, http.StatusBadRequest, verdict.ErrCodeInvalidProof, err.Error(), corrID, 0)
		}
	}

	if route.MaxBodyBytes > 0 && int64(len(in.RawBody)) > route.MaxBodyBytes {
		return e.reject(route, verdict.Provider(""), route.Mode, verdict.TierInvalid, http.StatusRequestEntityTooLarge, verdict.ErrCodePayloadTooLarge, "request body exceeds max_body_bytes", corrID, 0)
	}

	hdrMode := verdict.Mode(in.Headers.Get("X-Attest-Mode"))
	if hdrMode == "" {
		return e.handleMissingHeaders(route, corrID, now)
	}

	// Enforce route mode strictly — never allow client downgrade from Mode A to Mode B.
	if route.Mode != verdict.ModeEither && hdrMode != route.Mode {
		return e.reject(route, verdict.Provider(in.Headers.Get("X-Attest-Provider")), hdrMode, verdict.TierInvalid, http.StatusUnauthorized, verdict.ErrCodeInvalidProof, fmt.Sprintf("route requires mode=%s, got %s", route.Mode, hdrMode), corrID, 0)
	}

	var tv *verdict.TrustVerdict
	var errRes *ErrorResult

	switch hdrMode {
	case verdict.ModeSession:
		tv, errRes = e.verifyModeB(in.Headers.Get("X-Attest-Session"), corrID)
	case verdict.ModeProof:
		tv, errRes = e.verifyModeA(ctx, in, route, corrID)
	default:
		return e.reject(route, verdict.Provider(""), hdrMode, verdict.TierInvalid, http.StatusUnauthorized, verdict.ErrCodeInvalidProof, "unsupported X-Attest-Mode", corrID, 0)
	}

	if errRes != nil {
		if route.Enforcement == verdict.EnforcementShadow {
			shadowVerdict := &verdict.TrustVerdict{
				Tier:            verdict.TierInvalid,
				Provider:        verdict.Provider(in.Headers.Get("X-Attest-Provider")),
				Environment:     verdict.EnvProduction,
				AppIntegrity:    verdict.AppIntegrityUnknown,
				DeviceIntegrity: verdict.DeviceIntegrityUnknown,
				ReasonCodes:     []string{string(errRes.Code)},
				ActionHint:      verdict.ActionBlock,
				RemediationHint: errRes.RemediationHint,
				Enforced:        false,
				CorrelationID:   corrID,
				VerifiedAt:      now,
			}
			return e.finalize(route, hdrMode, shadowVerdict, true, http.StatusOK, "", "", 0)
		}
		prov := verdict.Provider(in.Headers.Get("X-Attest-Provider"))
		return e.rejectWithRemediation(route, prov, hdrMode, verdict.TierInvalid, errRes.Status, errRes.Code, errRes.Message, errRes.RemediationHint, corrID, errRes.RetryAfterSec)
	}

	tv.CorrelationID = corrID
	allowed, status, errCode := route.Evaluate(tv)
	return e.finalize(route, hdrMode, tv, allowed, status, errCode, string(errCode), 0)
}

func (e *Engine) verifyModeB(sessionToken, corrID string) (*verdict.TrustVerdict, *ErrorResult) {
	if e.cfg.Sessions == nil {
		return nil, &ErrorResult{Status: http.StatusInternalServerError, Code: verdict.ErrCodeInvalidProof, Message: "session manager not configured", CorrelationID: corrID}
	}
	if sessionToken == "" {
		return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeMissingProof, Message: "missing X-Attest-Session header", CorrelationID: corrID}
	}
	_, tv, err := e.cfg.Sessions.Verify(sessionToken)
	if err != nil {
		code := verdict.ErrCodeInvalidProof
		if errors.Is(err, session.ErrExpiredToken) {
			code = verdict.ErrCodeChallengeExpired
		}
		return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: code, Message: err.Error(), CorrelationID: corrID}
	}
	return tv, nil
}

func (e *Engine) verifyModeA(ctx context.Context, in RequestInput, route *verdict.RoutePolicy, corrID string) (*verdict.TrustVerdict, *ErrorResult) {
	if ver := in.Headers.Get("X-Attest-Version"); ver != "" && ver != "1" {
		return nil, &ErrorResult{Status: http.StatusBadRequest, Code: verdict.ErrCodeInvalidProof, Message: "unsupported X-Attest-Version", CorrelationID: corrID}
	}
	prov := verdict.Provider(in.Headers.Get("X-Attest-Provider"))
	if !prov.Valid() {
		return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: "invalid X-Attest-Provider", CorrelationID: corrID}
	}
	if !route.AllowsProvider(prov) {
		return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeProviderNotAllowed, Message: "provider disallowed on route", CorrelationID: corrID}
	}

	keyID := in.Headers.Get("X-Attest-Key-Id")
	challengeID := in.Headers.Get("X-Attest-Challenge-Id")
	nonce := in.Headers.Get("X-Attest-Nonce")
	timestamp := in.Headers.Get("X-Attest-Timestamp")
	proof := in.Headers.Get("X-Attest-Proof")
	authBound := in.Headers.Get("X-Attest-Auth-Bound") == "1"

	if route.BindAuthorization && !authBound {
		return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: "route requires X-Attest-Auth-Bound: 1", CorrelationID: corrID}
	}
	if challengeID == "" || proof == "" || nonce == "" {
		return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeMissingProof, Message: "missing challenge_id, nonce, or proof headers", CorrelationID: corrID}
	}

	// Cheap JWE pre-validation for Play Integrity BEFORE consuming challenge/calling Google.
	if prov == verdict.ProviderAndroidPlayIntegrity {
		if err := playintegrity.PreValidateJWE(proof); err != nil {
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
		}
	}

	// Atomically consume challenge BEFORE calling upstream or verifying signature.
	if _, err := e.cfg.Challenges.VerifyAndConsume(ctx, challengeID, nonce, challenge.PurposeAssert, prov, keyID); err != nil {
		return nil, mapChallengeError(err, corrID)
	}

	canonOut, err := canonical.Build(canonical.RequestInput{
		Method:            in.Method,
		Host:              in.Host,
		RawPathAndQuery:   in.RawRequestURI,
		ContentType:       in.ContentType,
		RawBody:           in.RawBody,
		Authorization:     in.Authorization,
		BindAuthorization: authBound || route.BindAuthorization,
		ChallengeID:       challengeID,
		Nonce:             nonce,
		Timestamp:         timestamp,
		Provider:          string(prov),
		KeyID:             keyID,
	})
	if err != nil {
		return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
	}

	switch prov {
	case verdict.ProviderIOSAppAttest:
		if e.cfg.Apple == nil {
			return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeProviderNotAllowed, Message: "ios_app_attest not configured", CorrelationID: corrID}
		}
		devKey, err := e.cfg.Keys.GetKey(ctx, keyID)
		if errors.Is(err, store.ErrKeyNotFound) {
			e.cfg.Metrics.RecordReattestRequired(prov)
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeReattestRequired, Message: "unknown key_id; re-attestation required", RemediationHint: verdict.RemediationReattest, CorrelationID: corrID, RetryAfterSec: 2}
		}
		if err != nil {
			return e.upstreamFailOpen(prov, "key store lookup failed", corrID), nil
		}
		if devKey.Revoked {
			return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeInvalidProof, Message: "key revoked", CorrelationID: corrID}
		}
		signCount, tv, err := e.cfg.Apple.VerifyAssertion(devKey, canonOut.RequestHash, proof)
		if err != nil {
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
		}
		accepted, err := e.cfg.Keys.AdvanceCounter(ctx, keyID, signCount)
		if err != nil {
			return e.upstreamFailOpen(prov, "counter update failed", corrID), nil
		}
		if !accepted {
			e.cfg.Metrics.RecordCounterReject(prov)
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeChallengeReplayed, Message: "replayed or out-of-window iOS signCount", CorrelationID: corrID}
		}
		return tv, nil

	case verdict.ProviderAndroidKeyAttestation:
		if e.cfg.AndroidKey == nil {
			return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeProviderNotAllowed, Message: "android_key_attestation not configured", CorrelationID: corrID}
		}
		devKey, err := e.cfg.Keys.GetKey(ctx, keyID)
		if errors.Is(err, store.ErrKeyNotFound) {
			e.cfg.Metrics.RecordReattestRequired(prov)
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeReattestRequired, Message: "unknown key_id; re-attestation required", RemediationHint: verdict.RemediationReattest, CorrelationID: corrID, RetryAfterSec: 2}
		}
		if err != nil {
			return e.upstreamFailOpen(prov, "key store lookup failed", corrID), nil
		}
		if devKey.Revoked {
			return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeInvalidProof, Message: "key revoked", CorrelationID: corrID}
		}
		tv, err := e.cfg.AndroidKey.VerifyAssertion(ctx, devKey, canonOut.CanonicalString, proof)
		if err != nil {
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
		}
		return tv, nil

	case verdict.ProviderAndroidPlayIntegrity:
		if e.cfg.PlayIntegrity == nil {
			return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeProviderNotAllowed, Message: "android_play_integrity not configured", CorrelationID: corrID}
		}
		pkg := in.Headers.Get("X-Attest-App-Id")
		if pkg == "" {
			pkg = e.cfg.DefaultPlayPackageName
		}
		tv, err := e.cfg.PlayIntegrity.VerifyToken(ctx, pkg, canonOut.RequestHashBase64URL(), proof)
		if err != nil {
			if errors.Is(err, playintegrity.ErrUpstreamUnavailable) {
				return e.upstreamFailOpen(prov, err.Error(), corrID), nil
			}
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
		}
		return tv, nil

	case verdict.ProviderMock:
		if e.cfg.Mock == nil || !mock.Enabled {
			return nil, &ErrorResult{Status: http.StatusForbidden, Code: verdict.ErrCodeProviderNotAllowed, Message: mock.ErrMockDisabled.Error(), CorrelationID: corrID}
		}
		devKey, err := e.cfg.Keys.GetKey(ctx, keyID)
		if errors.Is(err, store.ErrKeyNotFound) {
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeReattestRequired, Message: "unknown mock key_id", RemediationHint: verdict.RemediationReattest, CorrelationID: corrID}
		}
		if err != nil {
			return nil, &ErrorResult{Status: http.StatusInternalServerError, Code: verdict.ErrCodeUpstreamUnavailable, Message: err.Error(), CorrelationID: corrID}
		}
		tv, err := e.cfg.Mock.VerifyAssertion(devKey, canonOut.CanonicalString, proof)
		if err != nil {
			return nil, &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
		}
		return tv, nil
	}

	return nil, &ErrorResult{Status: http.StatusBadRequest, Code: verdict.ErrCodeInvalidProof, Message: "unsupported provider", CorrelationID: corrID}
}

// MintSession verifies a Mode A proof on POST /v1/sessions, enforces per-key_id rate
// limits, re-checks revocation/churn, and returns a fresh Mode B ES256 session JWT.
func (e *Engine) MintSession(ctx context.Context, in RequestInput) (string, int64, *verdict.TrustVerdict, *ErrorResult) {
	corrID := newCorrelationID()
	if e.cfg.Sessions == nil {
		return "", 0, nil, &ErrorResult{Status: http.StatusServiceUnavailable, Code: verdict.ErrCodeUpstreamUnavailable, Message: "session manager not configured", CorrelationID: corrID}
	}

	keyID := in.Headers.Get("X-Attest-Key-Id")
	if keyID != "" && !e.allowSessionMint(keyID) {
		return "", 0, nil, &ErrorResult{Status: http.StatusTooManyRequests, Code: verdict.ErrCodeRateLimited, Message: "session refresh rate limit exceeded for key_id", CorrelationID: corrID, RetryAfterSec: 60}
	}

	sessionRoute := &verdict.RoutePolicy{
		Match:        "POST /v1/sessions",
		Enforcement:  verdict.EnforcementEnforce,
		Mode:         verdict.ModeProof,
		MinTier:      verdict.TierDegraded,
		AllowSandbox: e.cfg.AllowSandboxAtAttest,
		MaxBodyBytes: verdict.DefaultMaxBodyBytes,
	}
	if mock.Enabled {
		sessionRoute.AllowedProviders = []verdict.Provider{
			verdict.ProviderIOSAppAttest,
			verdict.ProviderAndroidKeyAttestation,
			verdict.ProviderAndroidPlayIntegrity,
			verdict.ProviderMock,
		}
	}

	res := e.VerifyRequest(ctx, in, sessionRoute, true)
	if !res.Allowed {
		return "", 0, res.Verdict, &ErrorResult{
			Status:          res.Status,
			Code:            res.ErrorCode,
			Message:         res.ErrorMessage,
			RemediationHint: res.Verdict.RemediationHint,
			CorrelationID:   res.Verdict.CorrelationID,
			RetryAfterSec:   res.RetryAfter,
		}
	}

	tok, exp, err := e.cfg.Sessions.Issue(res.Verdict)
	if err != nil {
		return "", 0, nil, &ErrorResult{Status: http.StatusInternalServerError, Code: verdict.ErrCodeUpstreamUnavailable, Message: err.Error(), CorrelationID: corrID}
	}
	return tok, exp.Unix(), res.Verdict, nil
}

// JWKSJSON delegates to the ES256 session manager for /.well-known/jwks.json.
func (e *Engine) JWKSJSON() ([]byte, string, error) {
	if e.cfg.Sessions == nil {
		return []byte(`{"keys":[]}`), `"empty"`, nil
	}
	return e.cfg.Sessions.JWKSJSON()
}

func (e *Engine) handleMissingHeaders(route *verdict.RoutePolicy, corrID string, now time.Time) *VerifyResult {
	switch route.MissingHeaders {
	case verdict.MissingHeadersAllowLegacy:
		tv := &verdict.TrustVerdict{
			Tier:            verdict.TierDegraded,
			Environment:     verdict.EnvProduction,
			AppIntegrity:    verdict.AppIntegrityUnknown,
			DeviceIntegrity: verdict.DeviceIntegrityUnknown,
			ReasonCodes:     []string{"LEGACY_CLIENT_NO_ATTESTATION"},
			ActionHint:      verdict.ActionStepUpAuth,
			Enforced:        route.Enforcement == verdict.EnforcementEnforce,
			CorrelationID:   corrID,
			VerifiedAt:      now,
		}
		return e.finalize(route, route.Mode, tv, true, http.StatusOK, "", "", 0)
	case verdict.MissingHeadersDegrade:
		tv := &verdict.TrustVerdict{
			Tier:            verdict.TierDegraded,
			Environment:     verdict.EnvProduction,
			AppIntegrity:    verdict.AppIntegrityUnknown,
			DeviceIntegrity: verdict.DeviceIntegrityUnknown,
			ReasonCodes:     []string{"MISSING_ATTESTATION_HEADERS"},
			ActionHint:      verdict.ActionStepUpAuth,
			CorrelationID:   corrID,
			VerifiedAt:      now,
		}
		allowed, status, code := route.Evaluate(tv)
		return e.finalize(route, route.Mode, tv, allowed, status, code, string(code), 0)
	default:
		if route.Enforcement == verdict.EnforcementShadow {
			tv := &verdict.TrustVerdict{
				Tier:            verdict.TierInvalid,
				Environment:     verdict.EnvProduction,
				AppIntegrity:    verdict.AppIntegrityUnknown,
				DeviceIntegrity: verdict.DeviceIntegrityUnknown,
				ReasonCodes:     []string{"MISSING_PROOF"},
				ActionHint:      verdict.ActionBlock,
				Enforced:        false,
				CorrelationID:   corrID,
				VerifiedAt:      now,
			}
			return e.finalize(route, route.Mode, tv, true, http.StatusOK, "", "", 0)
		}
		return e.reject(route, "", route.Mode, verdict.TierInvalid, http.StatusUnauthorized, verdict.ErrCodeMissingProof, "missing X-Attest-* headers", corrID, 0)
	}
}

func (e *Engine) upstreamFailOpen(prov verdict.Provider, reason, corrID string) *verdict.TrustVerdict {
	return &verdict.TrustVerdict{
		Tier:            verdict.TierUpstreamFailOpen,
		Provider:        prov,
		Environment:     verdict.EnvProduction,
		AppIntegrity:    verdict.AppIntegrityUnknown,
		DeviceIntegrity: verdict.DeviceIntegrityUnknown,
		ReasonCodes:     []string{"UPSTREAM_FAIL_OPEN"},
		ActionHint:      verdict.ActionStepUpAuth,
		CorrelationID:   corrID,
		VerifiedAt:      e.cfg.Now().UTC(),
	}
}

func (e *Engine) reject(route *verdict.RoutePolicy, prov verdict.Provider, mode verdict.Mode, tier verdict.Tier, status int, code verdict.ErrorCode, msg, corrID string, retryAfter int) *VerifyResult {
	return e.rejectWithRemediation(route, prov, mode, tier, status, code, msg, verdict.RemediationNone, corrID, retryAfter)
}

func (e *Engine) rejectWithRemediation(route *verdict.RoutePolicy, prov verdict.Provider, mode verdict.Mode, tier verdict.Tier, status int, code verdict.ErrorCode, msg string, rem verdict.RemediationHint, corrID string, retryAfter int) *VerifyResult {
	tv := &verdict.TrustVerdict{
		Tier:            tier,
		Provider:        prov,
		Environment:     verdict.EnvProduction,
		AppIntegrity:    verdict.AppIntegrityUnknown,
		DeviceIntegrity: verdict.DeviceIntegrityUnknown,
		ReasonCodes:     []string{string(code)},
		ActionHint:      verdict.ActionBlock,
		RemediationHint: rem,
		Enforced:        true,
		CorrelationID:   corrID,
		VerifiedAt:      e.cfg.Now().UTC(),
	}
	return e.finalize(route, mode, tv, false, status, code, msg, retryAfter)
}

func (e *Engine) finalize(route *verdict.RoutePolicy, mode verdict.Mode, tv *verdict.TrustVerdict, allowed bool, status int, errCode verdict.ErrorCode, errMsg string, retryAfter int) *VerifyResult {
	e.cfg.Metrics.RecordVerification(tv.Provider, mode, tv.Tier, tv.ReasonCodes, route.Match, tv.Enforced)
	e.cfg.Logger.Info("attestkit.verify",
		"correlation_id", tv.CorrelationID,
		"route", route.Match,
		"mode", mode,
		"provider", tv.Provider,
		"tier", tv.Tier,
		"reasons", tv.ReasonCodes,
		"enforced", tv.Enforced,
		"allowed", allowed,
	)

	var vTok string
	if e.cfg.Sessions != nil {
		if tok, err := e.cfg.Sessions.SignVerdictToken(tv); err == nil {
			vTok = tok
		}
	}
	return &VerifyResult{
		Allowed:      allowed,
		Status:       status,
		ErrorCode:    errCode,
		ErrorMessage: errMsg,
		Verdict:      tv,
		VerdictToken: vTok,
		RetryAfter:   retryAfter,
	}
}

func (e *Engine) allowSessionMint(keyID string) bool {
	e.rateMu.Lock()
	defer e.rateMu.Unlock()

	now := e.cfg.Now()
	cutoff := now.Add(-time.Hour)
	recent := e.rateMap[keyID]
	kept := recent[:0]
	for _, ts := range recent {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= e.cfg.MaxSessionsPerKeyPerHour {
		e.rateMap[keyID] = kept
		return false
	}
	e.rateMap[keyID] = append(kept, now)
	return true
}

func mapChallengeError(err error, corrID string) *ErrorResult {
	switch {
	case errors.Is(err, challenge.ErrExpiredChallenge):
		return &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeChallengeExpired, Message: err.Error(), CorrelationID: corrID}
	case errors.Is(err, challenge.ErrReplayedChallenge):
		return &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeChallengeReplayed, Message: err.Error(), CorrelationID: corrID}
	default:
		return &ErrorResult{Status: http.StatusUnauthorized, Code: verdict.ErrCodeInvalidProof, Message: err.Error(), CorrelationID: corrID}
	}
}

func newCorrelationID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "ak_" + base64.RawURLEncoding.EncodeToString(b[:])
}
