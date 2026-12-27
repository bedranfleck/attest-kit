package httpmw_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/challenge"
	httpmw "github.com/bedranfleck/attest-kit/verifier-go/pkg/middleware/http"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/session"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verifier"
)

func newTestEngine(t *testing.T) (*verifier.Engine, *session.Manager) {
	t.Helper()
	spent := store.NewMemorySpentNonceStore()
	keys := store.NewMemoryDeviceKeyStore()
	chMgr, err := challenge.NewManager([]byte("0123456789abcdef0123456789abcdef"), 2*time.Minute, spent)
	if err != nil {
		t.Fatalf("challenge.NewManager: %v", err)
	}
	sk, err := session.GenerateDevKey("k1")
	if err != nil {
		t.Fatalf("GenerateDevKey: %v", err)
	}
	sessMgr, err := session.NewManager(session.Config{
		Issuer:    "https://attest.example.com",
		Audience:  "https://api.example.com",
		TTL:       15 * time.Minute,
		ActiveKey: sk,
	})
	if err != nil {
		t.Fatalf("session.NewManager: %v", err)
	}
	eng, err := verifier.New(verifier.Config{
		Challenges: chMgr,
		Sessions:   sessMgr,
		Keys:       keys,
	})
	if err != nil {
		t.Fatalf("verifier.New: %v", err)
	}
	return eng, sessMgr
}

func TestComposableMiddlewareAndControlPlaneEndpoints(t *testing.T) {
	eng, sessMgr := newTestEngine(t)

	pol, err := verdict.ParsePolicyYAML([]byte(`
defaults:
  max_body_bytes: 1024
  reject_dot_segments: true
  unmatched_route: fail_closed
routes:
  - match: "GET /v1/feed"
    mode: session
    allowed_providers: [ios_app_attest]
    min_tier: DEGRADED
  - match: "GET /v1/legacy"
    mode: session
    missing_headers: allow_legacy
    min_tier: DEGRADED
  - match: "GET /v1/degrade"
    mode: session
    missing_headers: degrade
    min_tier: DEGRADED
`))
	if err != nil {
		t.Fatalf("ParsePolicyYAML: %v", err)
	}

	ctrl := httpmw.ControlPlaneHandler(eng, pol)

	// 1. GET /healthz
	rec := httptest.NewRecorder()
	ctrl.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 /healthz, got %d", rec.Code)
	}

	// 2. GET /.well-known/jwks.json + If-None-Match -> 304 Not Modified
	recJWKS := httptest.NewRecorder()
	ctrl.ServeHTTP(recJWKS, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	etag := recJWKS.Header().Get("ETag")
	if recJWKS.Code != http.StatusOK || etag == "" {
		t.Fatalf("expected 200 + ETag on JWKS, got %d %q", recJWKS.Code, etag)
	}
	req304 := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	ctrl.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified with matching ETag, got %d", rec304.Code)
	}

	// 3. Mint a valid Mode B ES256 session JWT and verify via RequireSession & POST /v1/verify.
	tok, _, err := sessMgr.Issue(&verdict.TrustVerdict{
		Tier:        verdict.TierVerified,
		Provider:    verdict.ProviderIOSAppAttest,
		Environment: verdict.EnvProduction,
		KeyID:       "ios-key-1",
		AppID:       "TEAM.com.example.app",
		ReasonCodes: []string{},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	verifyPayload, _ := json.Marshal(map[string]any{
		"method":      "GET",
		"host":        "api.example.com",
		"request_uri": "/v1/feed",
		"headers": map[string]string{
			"X-Attest-Mode":    "session",
			"X-Attest-Session": tok,
		},
		"body_base64": base64.StdEncoding.EncodeToString([]byte("")),
	})
	recVerify := httptest.NewRecorder()
	ctrl.ServeHTTP(recVerify, httptest.NewRequest(http.MethodPost, "/v1/verify", bytes.NewReader(verifyPayload)))
	if recVerify.Code != http.StatusOK {
		t.Fatalf("expected 200 /v1/verify, got %d: %s", recVerify.Code, recVerify.Body.String())
	}
	var verifyOut map[string]any
	_ = json.Unmarshal(recVerify.Body.Bytes(), &verifyOut)
	if verifyOut["allowed"] != true || verifyOut["verdict_token"] == "" {
		t.Fatalf("expected allowed=true with verdict_token, got %+v", verifyOut)
	}

	// 4. RequireSession composable middleware (valid + missing token).
	nextOK := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tv, ok := httpmw.VerdictFromContext(r.Context())
		if !ok || tv == nil {
			t.Error("missing TrustVerdict in context")
		}
		w.WriteHeader(http.StatusOK)
	})
	sessMW := httpmw.RequireSession(eng, verdict.RoutePolicy{
		Match:            "GET /v1/feed",
		AllowedProviders: []verdict.Provider{verdict.ProviderIOSAppAttest},
	}, nextOK)

	reqOK := httptest.NewRequest(http.MethodGet, "/v1/feed", nil)
	reqOK.Header.Set("X-Attest-Mode", "session")
	reqOK.Header.Set("X-Attest-Session", tok)
	recOK := httptest.NewRecorder()
	sessMW.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected RequireSession 200, got %d", recOK.Code)
	}

	recMiss := httptest.NewRecorder()
	sessMW.ServeHTTP(recMiss, httptest.NewRequest(http.MethodGet, "/v1/feed", nil))
	if recMiss.Code != http.StatusUnauthorized || recMiss.Header().Get("X-Attest-Error") != string(verdict.ErrCodeMissingProof) {
		t.Fatalf("expected 401 MISSING_PROOF, got %d %s", recMiss.Code, recMiss.Header().Get("X-Attest-Error"))
	}

	// 5. RequireProof rejects missing headers cleanly.
	proofMW := httpmw.RequireProof(eng, verdict.RoutePolicy{Match: "POST /v1/pay"}, nextOK)
	recProof := httptest.NewRecorder()
	proofMW.ServeHTTP(recProof, httptest.NewRequest(http.MethodPost, "/v1/pay", bytes.NewBufferString(`{}`)))
	if recProof.Code != http.StatusUnauthorized {
		t.Fatalf("expected RequireProof 401 on missing headers, got %d", recProof.Code)
	}

	// 6. PolicyMiddleware: allow_legacy, degrade, unmatched fail_closed, and dot-segment rejection.
	polMW := httpmw.PolicyMiddleware(eng, pol, nextOK)

	recLegacy := httptest.NewRecorder()
	polMW.ServeHTTP(recLegacy, httptest.NewRequest(http.MethodGet, "/v1/legacy", nil))
	if recLegacy.Code != http.StatusOK {
		t.Fatalf("expected allow_legacy 200, got %d", recLegacy.Code)
	}

	recDegrade := httptest.NewRecorder()
	polMW.ServeHTTP(recDegrade, httptest.NewRequest(http.MethodGet, "/v1/degrade", nil))
	if recDegrade.Code != http.StatusOK {
		t.Fatalf("expected missing_headers:degrade with min_tier:DEGRADED -> 200, got %d", recDegrade.Code)
	}

	recUnmatched := httptest.NewRecorder()
	polMW.ServeHTTP(recUnmatched, httptest.NewRequest(http.MethodGet, "/v1/unknown", nil))
	if recUnmatched.Code != http.StatusForbidden {
		t.Fatalf("expected unmatched fail_closed -> 403, got %d", recUnmatched.Code)
	}

	dotReq := httptest.NewRequest(http.MethodGet, "/v1/feed", nil)
	dotReq.RequestURI = "/v1/../v1/feed"
	recDot := httptest.NewRecorder()
	polMW.ServeHTTP(recDot, dotReq)
	if recDot.Code != http.StatusBadRequest {
		t.Fatalf("expected dot-segment path -> 400, got %d", recDot.Code)
	}

	// 7. ControlPlaneHandler: /v1/challenges, /v1/attest, /v1/sessions + error responses.
	chReq := httptest.NewRequest(http.MethodPost, "/v1/challenges", bytes.NewBufferString(`{"purpose":"attest","provider":"android_play_integrity"}`))
	recCh := httptest.NewRecorder()
	ctrl.ServeHTTP(recCh, chReq)
	if recCh.Code != http.StatusOK {
		t.Fatalf("POST /v1/challenges expected 200, got %d: %s", recCh.Code, recCh.Body.String())
	}

	recChBad := httptest.NewRecorder()
	ctrl.ServeHTTP(recChBad, httptest.NewRequest(http.MethodPost, "/v1/challenges", bytes.NewBufferString(`{invalid`)))
	if recChBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON /v1/challenges expected 400, got %d", recChBad.Code)
	}

	recAttBad := httptest.NewRecorder()
	ctrl.ServeHTTP(recAttBad, httptest.NewRequest(http.MethodPost, "/v1/attest", bytes.NewBufferString(`{invalid`)))
	if recAttBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON /v1/attest expected 400, got %d", recAttBad.Code)
	}

	recAttMissing := httptest.NewRecorder()
	ctrl.ServeHTTP(recAttMissing, httptest.NewRequest(http.MethodPost, "/v1/attest", bytes.NewBufferString(`{"provider":"ios_app_attest"}`)))
	if recAttMissing.Code != http.StatusBadRequest {
		t.Fatalf("missing fields /v1/attest expected 400, got %d", recAttMissing.Code)
	}

	recSessMissing := httptest.NewRecorder()
	ctrl.ServeHTTP(recSessMissing, httptest.NewRequest(http.MethodPost, "/v1/sessions", nil))
	if recSessMissing.Code != http.StatusUnauthorized {
		t.Fatalf("missing proof /v1/sessions expected 401, got %d", recSessMissing.Code)
	}

	recVerifyBad := httptest.NewRecorder()
	ctrl.ServeHTTP(recVerifyBad, httptest.NewRequest(http.MethodPost, "/v1/verify", bytes.NewBufferString(`{invalid`)))
	if recVerifyBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON /v1/verify expected 400, got %d", recVerifyBad.Code)
	}
}

