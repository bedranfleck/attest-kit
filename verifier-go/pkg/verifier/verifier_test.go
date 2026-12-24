//go:build attestkit_mock

package verifier_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/challenge"
	httpmw "github.com/bedranfleck/attest-kit/verifier-go/pkg/middleware/http"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/mock"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/session"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verifier"
)

func TestEndToEndHTTPModeAModeBShadowAndSpoofing(t *testing.T) {
	spent := store.NewMemorySpentNonceStore()
	keys := store.NewMemoryDeviceKeyStore()
	chMgr, _ := challenge.NewManager([]byte("super-secret-hmac-key-32-bytes!!"), 2*time.Minute, spent)
	devSignKey, _ := session.GenerateDevKey("k1")
	sessMgr, _ := session.NewManager(session.Config{
		Issuer:    "https://attest.example.com",
		Audience:  "https://api.example.com",
		TTL:       15 * time.Minute,
		ActiveKey: devSignKey,
	})
	mockProv, err := mock.New()
	if err != nil {
		t.Fatalf("mock.New: %v", err)
	}

	eng, err := verifier.New(verifier.Config{
		Challenges:           chMgr,
		Sessions:             sessMgr,
		Keys:                 keys,
		Mock:                 mockProv,
		AllowSandboxAtAttest: true,
	})
	if err != nil {
		t.Fatalf("verifier.New: %v", err)
	}

	policy, err := verdict.ParsePolicyYAML([]byte(`
defaults:
  max_body_bytes: 64
  reject_dot_segments: true
  unmatched_route: fail_closed
routes:
  - match: "POST /v1/transfers/{id}"
    enforcement: enforce
    mode: proof
    bind_authorization: true
    allowed_providers: [mock]
    min_tier: VERIFIED
    allow_sandbox: true
  - match: "GET /v1/feed"
    enforcement: enforce
    mode: session
    allowed_providers: [mock]
    min_tier: VERIFIED
    allow_sandbox: true
  - match: "POST /v1/shadow"
    enforcement: shadow
    mode: proof
    allowed_providers: [mock]
    min_tier: VERIFIED
    allow_sandbox: true
`))
	if err != nil {
		t.Fatalf("ParsePolicyYAML: %v", err)
	}

	controlSrv := httptest.NewServer(httpmw.ControlPlaneHandler(eng, policy))
	defer controlSrv.Close()

	var seenVerdict *verdict.TrustVerdict
	var seenVerdictToken string
	var seenSpoofed string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenVerdict, _ = httpmw.VerdictFromContext(r.Context())
		seenVerdictToken = r.Header.Get("X-Attest-Verdict-Token")
		seenSpoofed = r.Header.Get("X-Attest-Verdict-Custom-Spoof")
		w.WriteHeader(http.StatusOK)
	})
	apiSrv := httptest.NewServer(httpmw.PolicyMiddleware(eng, policy, upstream))
	defer apiSrv.Close()

	// Step 1: Request attest challenge -> Attest mock P-256 device key -> receive session JWT.
	chResp, err := http.Post(controlSrv.URL+"/v1/challenges", "application/json", bytes.NewBufferString(`{"purpose":"attest","provider":"mock"}`))
	if err != nil || chResp.StatusCode != 200 {
		t.Fatalf("POST /v1/challenges failed: status=%v err=%v", chResp.StatusCode, err)
	}
	var chData challenge.IssuedChallenge
	_ = json.NewDecoder(chResp.Body).Decode(&chData)
	chResp.Body.Close()

	clientPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubPKIX, _ := x509.MarshalPKIXPublicKey(&clientPriv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubPKIX})

	attBody, _ := json.Marshal(map[string]any{
		"provider":      "mock",
		"challenge_id":  chData.ChallengeID,
		"nonce":         chData.Nonce,
		"app_id":        "com.example.wallet",
		"issue_session": true,
		"evidence": map[string]any{
			"public_key_pem": string(pubPEM),
		},
	})
	attResp, err := http.Post(controlSrv.URL+"/v1/attest", "application/json", bytes.NewReader(attBody))
	if err != nil || attResp.StatusCode != 200 {
		t.Fatalf("POST /v1/attest failed: status=%v err=%v", attResp.StatusCode, err)
	}
	var attOut verifier.AttestResponse
	_ = json.NewDecoder(attResp.Body).Decode(&attOut)
	attResp.Body.Close()
	if attOut.KeyID == "" || attOut.SessionToken == "" {
		t.Fatalf("expected key_id and session_token, got %+v", attOut)
	}

	// Step 2: Mode A signed transfer request with spoofed X-Attest-Verdict-* header.
	assertChResp, _ := http.Post(controlSrv.URL+"/v1/challenges", "application/json",
		bytes.NewBufferString(`{"purpose":"assert","provider":"mock","key_id":"`+attOut.KeyID+`"}`))
	var assertCh challenge.IssuedChallenge
	_ = json.NewDecoder(assertChResp.Body).Decode(&assertCh)
	assertChResp.Body.Close()

	payload := []byte(`{"amount":100}`)
	req, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/v1/transfers/tx-1?c=BRL", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer user-jwt")
	req.Header.Set("X-Attest-Verdict-Custom-Spoof", "SPOOFED") // must be stripped!

	canonOut, err := canonical.Build(canonical.RequestInput{
		Method:            req.Method,
		Host:              req.URL.Host,
		RawPathAndQuery:   "/v1/transfers/tx-1?c=BRL",
		ContentType:       "application/json",
		RawBody:           payload,
		Authorization:     "Bearer user-jwt",
		BindAuthorization: true,
		ChallengeID:       assertCh.ChallengeID,
		Nonce:             assertCh.Nonce,
		Timestamp:         "1766542815",
		Provider:          "mock",
		KeyID:             attOut.KeyID,
	})
	if err != nil {
		t.Fatalf("canonical.Build: %v", err)
	}
	sigDER, _ := ecdsa.SignASN1(rand.Reader, clientPriv, canonOut.RequestHash[:])

	req.Header.Set("X-Attest-Version", "1")
	req.Header.Set("X-Attest-Mode", "proof")
	req.Header.Set("X-Attest-Provider", "mock")
	req.Header.Set("X-Attest-Key-Id", attOut.KeyID)
	req.Header.Set("X-Attest-Challenge-Id", assertCh.ChallengeID)
	req.Header.Set("X-Attest-Nonce", assertCh.Nonce)
	req.Header.Set("X-Attest-Timestamp", "1766542815")
	req.Header.Set("X-Attest-Auth-Bound", "1")
	req.Header.Set("X-Attest-Proof", base64.RawURLEncoding.EncodeToString(sigDER))

	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("Mode A transfer failed: status=%v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
	if seenVerdict == nil || seenVerdict.Tier != verdict.TierVerified {
		t.Fatalf("expected VERIFIED verdict in context, got %+v", seenVerdict)
	}
	if seenSpoofed != "" {
		t.Fatalf("expected spoofed verdict header to be stripped, got %q", seenSpoofed)
	}
	if _, err := sessMgr.VerifyVerdictToken(seenVerdictToken); err != nil {
		t.Fatalf("expected valid signed X-Attest-Verdict-Token, got %v", err)
	}

	// Step 3: Replay same Mode A request -> 401 CHALLENGE_REPLAYED.
	reqReplay := req.Clone(req.Context())
	reqReplay.Body = io.NopCloser(bytes.NewReader(payload))
	respReplay, _ := http.DefaultClient.Do(reqReplay)
	if respReplay.StatusCode != http.StatusUnauthorized || respReplay.Header.Get("X-Attest-Error") != string(verdict.ErrCodeChallengeReplayed) {
		t.Fatalf("expected 401 CHALLENGE_REPLAYED on replay, got %d %s", respReplay.StatusCode, respReplay.Header.Get("X-Attest-Error"))
	}
	respReplay.Body.Close()

	// Step 4: Oversized body (>64 bytes) -> 413 PAYLOAD_TOO_LARGE.
	bigReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/v1/transfers/tx-2", bytes.NewReader(bytes.Repeat([]byte("a"), 128)))
	bigResp, _ := http.DefaultClient.Do(bigReq)
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized body, got %d", bigResp.StatusCode)
	}
	bigResp.Body.Close()

	// Step 5: Mode B session request succeeds; Mode B on Mode A route is rejected (no downgrade!).
	feedReq, _ := http.NewRequest(http.MethodGet, apiSrv.URL+"/v1/feed", nil)
	feedReq.Header.Set("X-Attest-Mode", "session")
	feedReq.Header.Set("X-Attest-Session", attOut.SessionToken)
	feedResp, _ := http.DefaultClient.Do(feedReq)
	if feedResp.StatusCode != http.StatusOK {
		t.Fatalf("expected Mode B /v1/feed to pass, got %d", feedResp.StatusCode)
	}
	feedResp.Body.Close()

	downgradeReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/v1/transfers/tx-3", bytes.NewReader(payload))
	downgradeReq.Header.Set("X-Attest-Mode", "session")
	downgradeReq.Header.Set("X-Attest-Session", attOut.SessionToken)
	downgradeResp, _ := http.DefaultClient.Do(downgradeReq)
	if downgradeResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected Mode B downgrade on Mode A route to fail 401, got %d", downgradeResp.StatusCode)
	}
	downgradeResp.Body.Close()

	// Step 6: Shadow route allows request without headers and sets Enforced=false.
	shadowReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/v1/shadow", bytes.NewReader([]byte(`{}`)))
	shadowResp, _ := http.DefaultClient.Do(shadowReq)
	if shadowResp.StatusCode != http.StatusOK || seenVerdict.Enforced {
		t.Fatalf("expected shadow route 200 with Enforced=false, got status=%d enforced=%v", shadowResp.StatusCode, seenVerdict.Enforced)
	}
	shadowResp.Body.Close()
}
