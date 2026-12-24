package verdict_test

import (
	"net/http"
	"testing"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestPolicyMatchAndShadowMode(t *testing.T) {
	yamlData := []byte(`
defaults:
  max_body_bytes: 131072
  reject_dot_segments: true
  unmatched_route: fail_closed
routes:
  - match: "POST /v1/transfers/{id}"
    enforcement: shadow
    missing_headers: allow_legacy
    mode: proof
    bind_authorization: true
    allowed_providers: [ios_app_attest, android_key_attestation]
    min_tier: VERIFIED
    allow_fail_open: false
  - match: "POST /v1/auth/login"
    enforcement: enforce
    mode: proof
    allowed_providers: [ios_app_attest, android_play_integrity]
    min_tier: DEGRADED
    allow_fail_open: false
`)
	p, err := verdict.ParsePolicyYAML(yamlData)
	if err != nil {
		t.Fatalf("ParsePolicyYAML: %v", err)
	}

	route, ok := p.Match("POST", "/v1/transfers/tx-123")
	if !ok {
		t.Fatal("expected parameterized transfer route to match")
	}
	if route.Enforcement != verdict.EnforcementShadow {
		t.Fatalf("expected shadow enforcement, got %s", route.Enforcement)
	}

	// In shadow mode, even INVALID is allowed through with Enforced=false.
	v := &verdict.TrustVerdict{
		Tier:        verdict.TierInvalid,
		Provider:    verdict.ProviderIOSAppAttest,
		Environment: verdict.EnvProduction,
	}
	allowed, status, _ := route.Evaluate(v)
	if !allowed || status != http.StatusOK || v.Enforced {
		t.Fatalf("expected shadow route to allow with Enforced=false; got allowed=%v status=%d enforced=%v", allowed, status, v.Enforced)
	}

	// UPSTREAM_FAIL_OPEN must NOT silently satisfy min_tier: DEGRADED when allow_fail_open=false.
	loginRoute, ok := p.Match("POST", "/v1/auth/login")
	if !ok {
		t.Fatal("expected login route to match")
	}
	failOpenVerdict := &verdict.TrustVerdict{
		Tier:        verdict.TierUpstreamFailOpen,
		Provider:    verdict.ProviderAndroidPlayIntegrity,
		Environment: verdict.EnvProduction,
	}
	allowed, status, errCode := loginRoute.Evaluate(failOpenVerdict)
	if allowed || status != http.StatusServiceUnavailable || errCode != verdict.ErrCodeUpstreamUnavailable {
		t.Fatalf("UPSTREAM_FAIL_OPEN must fail when allow_fail_open=false; got allowed=%v status=%d code=%s", allowed, status, errCode)
	}

	// Cross-provider downgrade check: android_key_attestation not allowed on login route.
	downgradeVerdict := &verdict.TrustVerdict{
		Tier:        verdict.TierVerified,
		Provider:    verdict.ProviderAndroidKeyAttestation,
		Environment: verdict.EnvProduction,
	}
	allowed, status, errCode = loginRoute.Evaluate(downgradeVerdict)
	if allowed || status != http.StatusForbidden || errCode != verdict.ErrCodeProviderNotAllowed {
		t.Fatalf("expected disallowed provider to be rejected; got allowed=%v status=%d code=%s", allowed, status, errCode)
	}
}
