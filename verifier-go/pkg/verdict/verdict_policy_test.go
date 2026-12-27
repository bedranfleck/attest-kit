package verdict_test

import (
	"net/http"
	"testing"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestProviderTierAndActionHelpers(t *testing.T) {
	for _, p := range []verdict.Provider{
		verdict.ProviderIOSAppAttest,
		verdict.ProviderAndroidKeyAttestation,
		verdict.ProviderAndroidPlayIntegrity,
		verdict.ProviderMock,
	} {
		if !p.Valid() {
			t.Fatalf("expected %q to be valid", p)
		}
	}
	if verdict.Provider("bogus").Valid() {
		t.Fatal("expected bogus provider to be invalid")
	}
	if !verdict.ProviderIOSAppAttest.IsKeyBased() || !verdict.ProviderAndroidKeyAttestation.IsKeyBased() || !verdict.ProviderMock.IsKeyBased() {
		t.Fatal("expected key-based providers to return true")
	}
	if verdict.ProviderAndroidPlayIntegrity.IsKeyBased() {
		t.Fatal("expected play integrity not to be key-based")
	}

	if verdict.TierVerified.Rank() <= verdict.TierDegraded.Rank() ||
		verdict.TierDegraded.Rank() <= verdict.TierSuspicious.Rank() ||
		verdict.TierSuspicious.Rank() <= verdict.TierInvalid.Rank() ||
		verdict.TierUpstreamFailOpen.Rank() != 0 {
		t.Fatal("unexpected tier ranking")
	}

	if verdict.TierInvalid.Satisfies(verdict.TierSuspicious, true) {
		t.Fatal("INVALID must never satisfy any minTier")
	}
	if verdict.TierUpstreamFailOpen.Satisfies(verdict.TierDegraded, false) {
		t.Fatal("UPSTREAM_FAIL_OPEN must fail when allowFailOpen=false")
	}
	if !verdict.TierUpstreamFailOpen.Satisfies(verdict.TierVerified, true) {
		t.Fatal("UPSTREAM_FAIL_OPEN must pass when allowFailOpen=true")
	}

	if verdict.DefaultActionHint(verdict.TierVerified) != verdict.ActionAllow ||
		verdict.DefaultActionHint(verdict.TierDegraded) != verdict.ActionStepUpAuth ||
		verdict.DefaultActionHint(verdict.TierUpstreamFailOpen) != verdict.ActionStepUpAuth ||
		verdict.DefaultActionHint(verdict.TierSuspicious) != verdict.ActionReview ||
		verdict.DefaultActionHint(verdict.TierInvalid) != verdict.ActionBlock {
		t.Fatal("unexpected DefaultActionHint mapping")
	}
}

func TestPolicyParseCompileMatchAndEvaluate(t *testing.T) {
	if _, err := verdict.ParsePolicyYAML([]byte("routes: [not: valid: yaml")); err == nil {
		t.Fatal("expected invalid YAML error")
	}

	// Empty match rejected.
	if _, err := verdict.ParsePolicyYAML([]byte("routes:\n  - min_tier: VERIFIED\n")); err == nil {
		t.Fatal("expected empty match error")
	}

	// Unknown provider rejected.
	if _, err := verdict.ParsePolicyYAML([]byte("routes:\n  - match: \"GET /x\"\n    allowed_providers: [unknown_prov]\n")); err == nil {
		t.Fatal("expected unknown provider error")
	}

	// Invalid ServeMux pattern recovered safely.
	if _, err := verdict.ParsePolicyYAML([]byte("routes:\n  - match: \"GET /bad/{unclosed\"\n")); err == nil {
		t.Fatal("expected invalid route pattern error")
	}

	// Valid YAML with defaults & explicit reject_dot_segments=false.
	pol, err := verdict.ParsePolicyYAML([]byte(`
defaults:
  reject_dot_segments: false
routes:
  - match: "POST /v1/transfers"
    enforcement: enforce
    min_tier: VERIFIED
    allowed_providers: [ios_app_attest]
  - match: "GET /v1/shadow"
    enforcement: shadow
    min_tier: VERIFIED
    allowed_providers: [ios_app_attest]
`))
	if err != nil {
		t.Fatalf("ParsePolicyYAML: %v", err)
	}
	if pol.RejectDotSegments() {
		t.Fatal("expected RejectDotSegments=false")
	}
	// Default RejectDotSegments on uninitialized Policy is true.
	var emptyPol verdict.Policy
	if !emptyPol.RejectDotSegments() {
		t.Fatal("expected default RejectDotSegments=true")
	}

	// Lazy compile on Match + unmatched route.
	lazy := &verdict.Policy{
		Routes: []verdict.RoutePolicy{{Match: "GET /v1/items"}},
	}
	if r, ok := lazy.Match("GET", "/v1/items"); !ok || r.MinTier != verdict.TierVerified {
		t.Fatalf("expected lazy Match hit, got ok=%v r=%+v", ok, r)
	}
	if _, ok := lazy.Match("DELETE", "/v1/missing"); ok {
		t.Fatal("expected unmatched route")
	}
	if _, ok := lazy.Match("GET", "://bad-uri"); ok {
		t.Fatal("expected invalid request URI not to match")
	}

	// Default AllowsProvider blocks mock when AllowedProviders is empty.
	defaultRoute := &verdict.RoutePolicy{Match: "GET /x"}
	if defaultRoute.AllowsProvider(verdict.ProviderMock) {
		t.Fatal("expected mock disallowed by default")
	}
	if !defaultRoute.AllowsProvider(verdict.ProviderIOSAppAttest) {
		t.Fatal("expected ios_app_attest allowed by default")
	}

	enforceRoute, _ := pol.Match("POST", "/v1/transfers")
	shadowRoute, _ := pol.Match("GET", "/v1/shadow")

	// 1. Disallowed provider: enforce -> 403, shadow -> 200.
	vDisallowed := &verdict.TrustVerdict{Provider: verdict.ProviderAndroidPlayIntegrity, Environment: verdict.EnvProduction, Tier: verdict.TierVerified}
	if ok, st, code := enforceRoute.Evaluate(vDisallowed); ok || st != http.StatusForbidden || code != verdict.ErrCodeProviderNotAllowed {
		t.Fatalf("expected 403 PROVIDER_NOT_ALLOWED, got ok=%v st=%d code=%s", ok, st, code)
	}
	if ok, st, _ := shadowRoute.Evaluate(vDisallowed); !ok || st != http.StatusOK || vDisallowed.Enforced {
		t.Fatalf("expected shadow allow for disallowed provider, got ok=%v st=%d", ok, st)
	}

	// 2. Sandbox disallowed: enforce -> 403 TIER_INSUFFICIENT, shadow -> 200.
	vSandbox := &verdict.TrustVerdict{Provider: verdict.ProviderIOSAppAttest, Environment: verdict.EnvSandbox, Tier: verdict.TierVerified}
	if ok, st, code := enforceRoute.Evaluate(vSandbox); ok || st != http.StatusForbidden || code != verdict.ErrCodeTierInsufficient {
		t.Fatalf("expected 403 TIER_INSUFFICIENT for sandbox, got ok=%v st=%d code=%s", ok, st, code)
	}
	vSandboxShadow := &verdict.TrustVerdict{Provider: verdict.ProviderIOSAppAttest, Environment: verdict.EnvSandbox, Tier: verdict.TierVerified}
	if ok, st, _ := shadowRoute.Evaluate(vSandboxShadow); !ok || st != http.StatusOK {
		t.Fatalf("expected shadow allow for sandbox, got ok=%v st=%d", ok, st)
	}

	// 3. Tier failures: INVALID -> 401, UPSTREAM_FAIL_OPEN -> 503, DEGRADED (under VERIFIED) -> 403, shadow -> 200.
	vInvalid := &verdict.TrustVerdict{Provider: verdict.ProviderIOSAppAttest, Environment: verdict.EnvProduction, Tier: verdict.TierInvalid}
	if ok, st, code := enforceRoute.Evaluate(vInvalid); ok || st != http.StatusUnauthorized || code != verdict.ErrCodeInvalidProof {
		t.Fatalf("expected 401 INVALID_PROOF, got ok=%v st=%d code=%s", ok, st, code)
	}
	vUpstream := &verdict.TrustVerdict{Provider: verdict.ProviderIOSAppAttest, Environment: verdict.EnvProduction, Tier: verdict.TierUpstreamFailOpen}
	if ok, st, code := enforceRoute.Evaluate(vUpstream); ok || st != http.StatusServiceUnavailable || code != verdict.ErrCodeUpstreamUnavailable {
		t.Fatalf("expected 503 UPSTREAM_UNAVAILABLE, got ok=%v st=%d code=%s", ok, st, code)
	}
	vDegraded := &verdict.TrustVerdict{Provider: verdict.ProviderIOSAppAttest, Environment: verdict.EnvProduction, Tier: verdict.TierDegraded}
	if ok, st, code := enforceRoute.Evaluate(vDegraded); ok || st != http.StatusForbidden || code != verdict.ErrCodeTierInsufficient {
		t.Fatalf("expected 403 TIER_INSUFFICIENT, got ok=%v st=%d code=%s", ok, st, code)
	}
	if ok, st, _ := shadowRoute.Evaluate(vDegraded); !ok || st != http.StatusOK {
		t.Fatalf("expected shadow allow for degraded tier, got ok=%v st=%d", ok, st)
	}
}
