package playintegrity_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/playintegrity"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

type stubDecoder struct {
	calls   int
	payload *playintegrity.TokenPayloadExternal
	err     error
}

func (s *stubDecoder) Decode(_ context.Context, _, _ string) (*playintegrity.TokenPayloadExternal, error) {
	s.calls++
	return s.payload, s.err
}

const sampleJWE = "eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIn0.encKey12345.iv12345.ciphertext12345.tag12345"

func TestPlayIntegrityPreValidationSignalsAndCircuitBreaker(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	pkg := "com.example.wallet"
	reqHash := "expectedRequestHashBase64UrlNoPad1234567890"

	stub := &stubDecoder{}
	v, err := playintegrity.NewVerifier(playintegrity.Config{
		Decoder: stub,
		AllowedApps: []playintegrity.AllowedApp{
			{
				PackageName:          pkg,
				MinVersionCode:       50,
				CertDigestsB64URL:    []string{"validCertDigestB64URL"},
				RequireStrongOnAPI33: true,
			},
		},
		FailureThreshold: 2,
		CircuitCooldown:  time.Minute,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	// 1. Garbage token MUST fail pre-validation with ZERO upstream Google calls.
	if _, err := v.VerifyToken(ctx, pkg, reqHash, "not-a-jwe"); !errors.Is(err, playintegrity.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for garbage token, got %v", err)
	}
	if stub.calls != 0 {
		t.Fatalf("expected 0 Google RPC calls on invalid JWE, got %d", stub.calls)
	}

	// 2. Valid Strong Integrity + PLAY_RECOGNIZED -> VERIFIED.
	p := &playintegrity.TokenPayloadExternal{}
	p.RequestDetails.RequestPackageName = pkg
	p.RequestDetails.RequestHash = reqHash
	p.RequestDetails.TimestampMillis = strconv.FormatInt(now.UnixMilli(), 10)
	p.AppIntegrity.AppRecognitionVerdict = "PLAY_RECOGNIZED"
	p.AppIntegrity.PackageName = pkg
	p.AppIntegrity.VersionCode = "55"
	p.AppIntegrity.CertificateSha256 = []string{"validCertDigestB64URL"}
	p.DeviceIntegrity.DeviceRecognitionVerdict = []string{"MEETS_STRONG_INTEGRITY", "MEETS_DEVICE_INTEGRITY"}
	p.AccountDetails.AppLicensingVerdict = "LICENSED"
	stub.payload = p

	tv, err := v.VerifyToken(ctx, pkg, reqHash, sampleJWE)
	if err != nil || tv.Tier != verdict.TierVerified {
		t.Fatalf("expected VERIFIED, got tv=%+v err=%v", tv, err)
	}

	// 3. appIntegrity.packageName mismatch MUST be rejected.
	p.AppIntegrity.PackageName = "com.evil.clone"
	if _, err := v.VerifyToken(ctx, pkg, reqHash, sampleJWE); !errors.Is(err, playintegrity.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for appIntegrity.packageName mismatch, got %v", err)
	}
	p.AppIntegrity.PackageName = pkg

	// 4. App Access Risk (CONTROLLING) -> SUSPICIOUS + PLAY_CLOSE_ACCESS_RISK remediation hint.
	p.EnvironmentDetails = &struct {
		PlayProtectVerdict   string `json:"playProtectVerdict"`
		AppAccessRiskVerdict *struct {
			AppsDetected []string `json:"appsDetected"`
		} `json:"appAccessRiskVerdict,omitempty"`
	}{
		PlayProtectVerdict: "NO_ISSUES",
		AppAccessRiskVerdict: &struct {
			AppsDetected []string `json:"appsDetected"`
		}{AppsDetected: []string{"UNKNOWN_CONTROLLING"}},
	}
	tvRisk, err := v.VerifyToken(ctx, pkg, reqHash, sampleJWE)
	if err != nil || tvRisk.Tier != verdict.TierSuspicious || tvRisk.RemediationHint != verdict.RemediationPlayCloseAccessRisk {
		t.Fatalf("expected SUSPICIOUS + PLAY_CLOSE_ACCESS_RISK, got tv=%+v err=%v", tvRisk, err)
	}

	// 5. Circuit breaker trips after 2 consecutive upstream errors and short-circuits 3rd call.
	stub.err = playintegrity.ErrUpstreamUnavailable
	callsBefore := stub.calls
	_, _ = v.VerifyToken(ctx, pkg, reqHash, sampleJWE)
	_, _ = v.VerifyToken(ctx, pkg, reqHash, sampleJWE)
	_, err3 := v.VerifyToken(ctx, pkg, reqHash, sampleJWE)
	if !errors.Is(err3, playintegrity.ErrUpstreamUnavailable) {
		t.Fatalf("expected ErrUpstreamUnavailable from open circuit, got %v", err3)
	}
	if stub.calls-callsBefore != 2 {
		t.Fatalf("expected circuit breaker to block 3rd RPC call, got %d calls", stub.calls-callsBefore)
	}
}
