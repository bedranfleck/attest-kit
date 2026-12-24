// Package playintegrity implements Android Play Integrity Standard API verification
// with JWE pre-validation, concurrency bulkhead, circuit breaker, OS-aware verdicts,
// recentDeviceActivity farm detection, and Play remediation hints.
package playintegrity

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

const (
	// MaxTokenBytes caps JWE integrity tokens prior to calling Google.
	MaxTokenBytes = 16 * 1024
	// DefaultRPCTimeout enforces a strict 2s ceiling on decodeIntegrityToken calls.
	DefaultRPCTimeout = 2 * time.Second
	// DefaultFreshnessWindow bounds Google's timestampMillis age.
	DefaultFreshnessWindow = 120 * time.Second
)

var (
	ErrInvalidToken        = errors.New("invalid play integrity token")
	ErrUpstreamUnavailable = errors.New("play integrity upstream unavailable")
)

// TokenPayloadExternal mirrors Google Play Integrity API's decodeIntegrityToken response.
type TokenPayloadExternal struct {
	RequestDetails struct {
		RequestPackageName string `json:"requestPackageName"`
		RequestHash        string `json:"requestHash"`
		Nonce              string `json:"nonce"`
		TimestampMillis    string `json:"timestampMillis"`
	} `json:"requestDetails"`
	AppIntegrity struct {
		AppRecognitionVerdict string   `json:"appRecognitionVerdict"`
		PackageName           string   `json:"packageName"`
		CertificateSha256     []string `json:"certificateSha256Digest"` // base64url nopad
		VersionCode           string   `json:"versionCode"`
	} `json:"appIntegrity"`
	DeviceIntegrity struct {
		DeviceRecognitionVerdict []string `json:"deviceRecognitionVerdict"`
		RecentDeviceActivity     *struct {
			DeviceActivityLevel string `json:"deviceActivityLevel"`
		} `json:"recentDeviceActivity,omitempty"`
		DeviceAttributes *struct {
			SDKVersion int `json:"sdkVersion"`
		} `json:"deviceAttributes,omitempty"`
	} `json:"deviceIntegrity"`
	AccountDetails struct {
		AppLicensingVerdict string `json:"appLicensingVerdict"`
	} `json:"accountDetails"`
	EnvironmentDetails *struct {
		PlayProtectVerdict   string `json:"playProtectVerdict"`
		AppAccessRiskVerdict *struct {
			AppsDetected []string `json:"appsDetected"`
		} `json:"appAccessRiskVerdict,omitempty"`
	} `json:"environmentDetails,omitempty"`
}

// Decoder calls Google's Play Integrity decodeIntegrityToken API (abstracted for testing).
type Decoder interface {
	Decode(ctx context.Context, packageName, integrityToken string) (*TokenPayloadExternal, error)
}

// GoogleAPIDecoder implements Decoder over Google's REST endpoint with OAuth bearer injection.
type GoogleAPIDecoder struct {
	HTTPClient *http.Client
	BaseURL    string // Defaults to https://playintegrity.googleapis.com
	AuthToken  func(ctx context.Context) (string, error)
}

// Decode submits an encrypted JWE token to playintegrity.googleapis.com.
func (g *GoogleAPIDecoder) Decode(ctx context.Context, packageName, integrityToken string) (*TokenPayloadExternal, error) {
	base := g.BaseURL
	if base == "" {
		base = "https://playintegrity.googleapis.com"
	}
	bearer, err := g.AuthToken(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: fetch oauth token: %v", ErrUpstreamUnavailable, err)
	}

	reqBody, _ := json.Marshal(map[string]string{"integrity_token": integrityToken})
	url := fmt.Sprintf("%s/v1/%s:decodeIntegrityToken", strings.TrimRight(base, "/"), packageName)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")

	hc := g.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: DefaultRPCTimeout}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstreamUnavailable, err)
	}
	defer resp.Body.Close()

	// Distinguish malformed/invalid client tokens (400/403) from genuine upstream outages (429/5xx).
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%w: google rejected token with HTTP %d", ErrInvalidToken, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: google returned HTTP %d", ErrUpstreamUnavailable, resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, fmt.Errorf("%w: read google response: %v", ErrUpstreamUnavailable, err)
	}
	var wrapper struct {
		TokenPayloadExternal TokenPayloadExternal `json:"tokenPayloadExternal"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, fmt.Errorf("%w: decode google response: %v", ErrUpstreamUnavailable, err)
	}
	return &wrapper.TokenPayloadExternal, nil
}

// AllowedApp configures expected Play Integrity app metadata.
type AllowedApp struct {
	PackageName         string
	MinVersionCode      int64
	CertDigestsB64URL   []string // base64url nopad SHA-256 of APK signing cert(s)
	RequireLicensed     bool
	RequireStrongOnAPI33 bool
}

// Config configures the Play Integrity verifier.
type Config struct {
	Decoder          Decoder
	AllowedApps      []AllowedApp
	RPCTimeout       time.Duration
	MaxConcurrency   int
	FreshnessWindow  time.Duration
	FailureThreshold int           // Consecutive upstream failures to trip circuit breaker (default 5)
	CircuitCooldown  time.Duration // Circuit open duration (default 30s)
	Now              func() time.Time
}

// Verifier evaluates Play Integrity tokens with bulkhead and circuit-breaker protection.
type Verifier struct {
	cfg     Config
	apps    map[string]AllowedApp
	sem     chan struct{}
	cbMu    sync.Mutex
	cbFails int
	cbOpen  time.Time
}

// AttestEvidence is the JSON evidence payload sent to POST /v1/attest for android_play_integrity.
type AttestEvidence struct {
	IntegrityToken string `json:"integrity_token"`
}

// NewVerifier creates a hardened Play Integrity verifier.
func NewVerifier(cfg Config) (*Verifier, error) {
	if cfg.Decoder == nil {
		return nil, errors.New("playintegrity verifier requires Decoder")
	}
	if len(cfg.AllowedApps) == 0 {
		return nil, errors.New("playintegrity verifier requires at least one AllowedApp")
	}
	if cfg.RPCTimeout <= 0 {
		cfg.RPCTimeout = DefaultRPCTimeout
	}
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = 64
	}
	if cfg.FreshnessWindow <= 0 {
		cfg.FreshnessWindow = DefaultFreshnessWindow
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 5
	}
	if cfg.CircuitCooldown <= 0 {
		cfg.CircuitCooldown = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	appMap := make(map[string]AllowedApp, len(cfg.AllowedApps))
	for _, a := range cfg.AllowedApps {
		appMap[a.PackageName] = a
	}

	return &Verifier{
		cfg:  cfg,
		apps: appMap,
		sem:  make(chan struct{}, cfg.MaxConcurrency),
	}, nil
}

// PreValidateJWE cheaply validates compact 5-segment JWE structure before burning Google quota.
func PreValidateJWE(token string) error {
	if len(token) < 32 || len(token) > MaxTokenBytes {
		return fmt.Errorf("%w: token length out of bounds", ErrInvalidToken)
	}
	if strings.Count(token, ".") != 4 {
		return fmt.Errorf("%w: token is not a 5-segment compact JWE", ErrInvalidToken)
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("%w: illegal JWE character", ErrInvalidToken)
		}
	}
	return nil
}

// VerifyToken validates a Play Integrity Standard token bound to expectedRequestHashB64URL.
func (v *Verifier) VerifyToken(ctx context.Context, packageName, expectedRequestHashB64URL, token string) (*verdict.TrustVerdict, error) {
	appCfg, ok := v.apps[packageName]
	if !ok {
		return nil, fmt.Errorf("%w: package %q not in allowlist", ErrInvalidToken, packageName)
	}
	if err := PreValidateJWE(token); err != nil {
		return nil, err
	}

	if v.isCircuitOpen() {
		return nil, fmt.Errorf("%w: play integrity circuit breaker open", ErrUpstreamUnavailable)
	}

	// Acquire bulkhead slot.
	rpcCtx, cancel := context.WithTimeout(ctx, v.cfg.RPCTimeout)
	defer cancel()
	select {
	case v.sem <- struct{}{}:
		defer func() { <-v.sem }()
	case <-rpcCtx.Done():
		return nil, fmt.Errorf("%w: bulkhead saturated", ErrUpstreamUnavailable)
	}

	payload, err := v.cfg.Decoder.Decode(rpcCtx, packageName, token)
	if err != nil {
		if errors.Is(err, ErrUpstreamUnavailable) {
			v.recordUpstreamFailure()
		}
		return nil, err
	}
	v.recordUpstreamSuccess()

	return v.evaluatePayload(appCfg, expectedRequestHashB64URL, payload)
}

func (v *Verifier) evaluatePayload(appCfg AllowedApp, expectedHash string, p *TokenPayloadExternal) (*verdict.TrustVerdict, error) {
	now := v.cfg.Now().UTC()

	// 1. Request details binding.
	if p.RequestDetails.RequestPackageName != appCfg.PackageName {
		return nil, fmt.Errorf("%w: requestPackageName mismatch", ErrInvalidToken)
	}
	if subtle.ConstantTimeCompare([]byte(p.RequestDetails.RequestHash), []byte(expectedHash)) != 1 {
		return nil, fmt.Errorf("%w: requestHash mismatch", ErrInvalidToken)
	}
	tsMillis, err := strconv.ParseInt(p.RequestDetails.TimestampMillis, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid timestampMillis", ErrInvalidToken)
	}
	age := now.Sub(time.UnixMilli(tsMillis))
	if age < -v.cfg.FreshnessWindow || age > v.cfg.FreshnessWindow {
		return nil, fmt.Errorf("%w: token timestamp outside freshness window", ErrInvalidToken)
	}

	tv := &verdict.TrustVerdict{
		Tier:            verdict.TierVerified,
		Provider:        verdict.ProviderAndroidPlayIntegrity,
		Environment:     verdict.EnvProduction,
		AppID:           appCfg.PackageName,
		HardwareBacked:  true,
		SecurityLevel:   verdict.SecurityLevelPlayManaged,
		AppIntegrity:    verdict.AppIntegrityVerified,
		DeviceIntegrity: verdict.DeviceIntegrityDevice,
		ReasonCodes:     []string{},
		RemediationHint: verdict.RemediationNone,
		VerifiedAt:      now,
	}

	// 2. App integrity: MUST verify appIntegrity.packageName matches requestPackageName.
	if p.AppIntegrity.PackageName != "" && p.AppIntegrity.PackageName != appCfg.PackageName {
		return nil, fmt.Errorf("%w: appIntegrity.packageName mismatch", ErrInvalidToken)
	}
	if p.AppIntegrity.AppRecognitionVerdict != "PLAY_RECOGNIZED" {
		tv.Tier = verdict.TierSuspicious
		tv.AppIntegrity = verdict.AppIntegrityUnrecognized
		tv.AddReason("UNRECOGNIZED_APP_BINARY")
	}
	if appCfg.MinVersionCode > 0 && p.AppIntegrity.VersionCode != "" {
		vc, err := strconv.ParseInt(p.AppIntegrity.VersionCode, 10, 64)
		if err != nil || vc < appCfg.MinVersionCode {
			tv.Tier = verdict.TierSuspicious
			tv.AppIntegrity = verdict.AppIntegrityUnverified
			tv.AddReason("APP_VERSION_OUTDATED")
		}
	}
	if len(appCfg.CertDigestsB64URL) > 0 && !anyStringMatchCT(p.AppIntegrity.CertificateSha256, appCfg.CertDigestsB64URL) {
		return nil, fmt.Errorf("%w: app signing certificateSha256Digest mismatch", ErrInvalidToken)
	}

	// 3. OS-aware Device Integrity grading (post-May 2025 hardware-backed verdicts).
	verdicts := p.DeviceIntegrity.DeviceRecognitionVerdict
	hasStrong := slices.Contains(verdicts, "MEETS_STRONG_INTEGRITY")
	hasDevice := slices.Contains(verdicts, "MEETS_DEVICE_INTEGRITY")
	hasBasic := slices.Contains(verdicts, "MEETS_BASIC_INTEGRITY")
	hasVirtual := slices.Contains(verdicts, "MEETS_VIRTUAL_INTEGRITY")
	sdkVer := 0
	if p.DeviceIntegrity.DeviceAttributes != nil {
		sdkVer = p.DeviceIntegrity.DeviceAttributes.SDKVersion
	}

	switch {
	case hasStrong:
		tv.DeviceIntegrity = verdict.DeviceIntegrityStrong
	case hasDevice:
		tv.DeviceIntegrity = verdict.DeviceIntegrityDevice
		if appCfg.RequireStrongOnAPI33 && sdkVer >= 33 {
			tv.AddReason("PLAY_ONLY_DEVICE_INTEGRITY")
			tv.RemediationHint = verdict.RemediationPlayGetStrong
			if tv.Tier == verdict.TierVerified {
				tv.Tier = verdict.TierDegraded
			}
		}
	case hasBasic:
		tv.DeviceIntegrity = verdict.DeviceIntegrityBasic
		tv.HardwareBacked = false
		tv.AddReason("PLAY_ONLY_BASIC_INTEGRITY")
		tv.RemediationHint = verdict.RemediationPlayGetIntegrity
		if tv.Tier == verdict.TierVerified {
			tv.Tier = verdict.TierDegraded
		}
	case hasVirtual:
		tv.DeviceIntegrity = verdict.DeviceIntegrityVirtual
		tv.HardwareBacked = false
		tv.Tier = verdict.TierSuspicious
		tv.AddReason("EMULATOR_OR_VIRTUAL_DEVICE")
	default:
		tv.DeviceIntegrity = verdict.DeviceIntegrityCompromised
		tv.HardwareBacked = false
		tv.Tier = verdict.TierSuspicious
		tv.AddReason("DEVICE_INTEGRITY_FAILED")
		tv.RemediationHint = verdict.RemediationPlayGetIntegrity
	}

	// 4. Recent Device Activity (Play's primary anti-farm signal).
	if p.DeviceIntegrity.RecentDeviceActivity != nil {
		switch p.DeviceIntegrity.RecentDeviceActivity.DeviceActivityLevel {
		case "LEVEL_4":
			tv.Tier = verdict.TierSuspicious
			tv.AddReason("HIGH_DEVICE_ACTIVITY")
		case "LEVEL_3":
			tv.AddReason("ELEVATED_DEVICE_ACTIVITY")
			if tv.Tier == verdict.TierVerified {
				tv.Tier = verdict.TierDegraded
			}
		}
	}

	// 5. Account licensing.
	if p.AccountDetails.AppLicensingVerdict == "UNLICENSED" {
		tv.AddReason("APP_UNLICENSED")
		if appCfg.RequireLicensed {
			tv.Tier = verdict.TierSuspicious
			tv.RemediationHint = verdict.RemediationPlayGetLicensed
		} else if tv.Tier == verdict.TierVerified {
			tv.Tier = verdict.TierDegraded
			tv.RemediationHint = verdict.RemediationPlayGetLicensed
		}
	}

	// 6. Environment details (App Access Risk overlay/RAT + Play Protect).
	if p.EnvironmentDetails != nil {
		if p.EnvironmentDetails.PlayProtectVerdict == "HIGH_RISK" || p.EnvironmentDetails.PlayProtectVerdict == "MEDIUM_RISK" {
			tv.Tier = verdict.TierSuspicious
			tv.AddReason("PLAY_PROTECT_RISK")
		}
		if p.EnvironmentDetails.AppAccessRiskVerdict != nil {
			for _, risk := range p.EnvironmentDetails.AppAccessRiskVerdict.AppsDetected {
				if strings.Contains(risk, "CONTROLLING") || strings.Contains(risk, "CAPTURING") {
					tv.Tier = verdict.TierSuspicious
					tv.AddReason("APP_ACCESS_RISK_" + risk)
					tv.RemediationHint = verdict.RemediationPlayCloseAccessRisk
				}
			}
		}
	}

	tv.ActionHint = verdict.DefaultActionHint(tv.Tier)
	return tv, nil
}

func (v *Verifier) isCircuitOpen() bool {
	v.cbMu.Lock()
	defer v.cbMu.Unlock()
	return !v.cbOpen.IsZero() && v.cfg.Now().Before(v.cbOpen)
}

func (v *Verifier) recordUpstreamFailure() {
	v.cbMu.Lock()
	defer v.cbMu.Unlock()
	v.cbFails++
	if v.cbFails >= v.cfg.FailureThreshold {
		v.cbOpen = v.cfg.Now().Add(v.cfg.CircuitCooldown)
	}
}

func (v *Verifier) recordUpstreamSuccess() {
	v.cbMu.Lock()
	defer v.cbMu.Unlock()
	v.cbFails = 0
	v.cbOpen = time.Time{}
}

func anyStringMatchCT(got []string, allowed []string) bool {
	for _, g := range got {
		for _, a := range allowed {
			if subtle.ConstantTimeCompare([]byte(g), []byte(a)) == 1 {
				return true
			}
		}
	}
	return false
}
