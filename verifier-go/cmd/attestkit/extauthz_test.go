package main

import (
	"context"
	"net/http"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc/codes"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/challenge"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/session"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verifier"
)

func TestExtAuthzPartialBodyRejectionAndHeaderSpoofing(t *testing.T) {
	ctx := context.Background()
	spent := store.NewMemorySpentNonceStore()
	keys := store.NewMemoryDeviceKeyStore()
	chMgr, _ := challenge.NewManager([]byte("0123456789abcdef0123456789abcdef"), 2*time.Minute, spent)
	sk, _ := session.GenerateDevKey("k1")
	sessMgr, _ := session.NewManager(session.Config{
		Issuer:    "https://attest.example.com",
		Audience:  "https://api.example.com",
		TTL:       15 * time.Minute,
		ActiveKey: sk,
	})
	eng, _ := verifier.New(verifier.Config{
		Challenges: chMgr,
		Sessions:   sessMgr,
		Keys:       keys,
	})

	pol, err := verdict.ParsePolicyYAML([]byte(`
defaults:
  max_body_bytes: 1024
  reject_dot_segments: true
routes:
  - match: "POST /v1/transfers"
    mode: proof
    min_tier: VERIFIED
  - match: "GET /v1/feed"
    mode: session
    allowed_providers: [ios_app_attest]
    min_tier: VERIFIED
`))
	if err != nil {
		t.Fatalf("ParsePolicyYAML: %v", err)
	}

	srv := &extAuthzServer{engine: eng, policy: pol}

	// 1. BLOCKER-3 test: Envoy partial body truncation (Content-Length 500 > len(RawBody) 10) MUST be hard-rejected with 413!
	partialReq := &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Method:  "POST",
					Host:    "api.example.com",
					Path:    "/v1/transfers",
					Headers: map[string]string{"content-length": "500"},
					RawBody: []byte("0123456789"),
				},
			},
		},
	}
	resp, err := srv.Check(ctx, partialReq)
	if err != nil {
		t.Fatalf("Check partial: %v", err)
	}
	if resp.GetStatus().GetCode() == int32(codes.OK) || resp.GetDeniedResponse().GetStatus().GetCode() != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on partial body truncation, got %+v", resp)
	}

	// 2. BLOCKER-3 test: Valid Mode B session + spoofed X-Attest-Verdict-Tier header -> strips spoofed header & injects OVERWRITE signed token.
	validTok, _, err := sessMgr.Issue(&verdict.TrustVerdict{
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

	okReq := &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Method: "GET",
					Host:   "api.example.com",
					Path:   "/v1/feed",
					Headers: map[string]string{
						"x-attest-mode":          "session",
						"x-attest-session":       validTok,
						"x-attest-verdict-spoof": "HACKED",
					},
				},
			},
		},
	}
	okResp, err := srv.Check(ctx, okReq)
	if err != nil {
		t.Fatalf("Check ok: %v", err)
	}
	if okResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("expected OK response, got %+v", okResp)
	}
	foundRemove := false
	for _, h := range okResp.GetOkResponse().GetHeadersToRemove() {
		if h == "x-attest-verdict-spoof" {
			foundRemove = true
		}
	}
	if !foundRemove {
		t.Fatalf("expected spoofed verdict header in HeadersToRemove, got %v", okResp.GetOkResponse().GetHeadersToRemove())
	}
	foundSignedToken := false
	for _, h := range okResp.GetOkResponse().GetHeaders() {
		if h.GetHeader().GetKey() == "x-attest-verdict-token" && h.GetHeader().GetValue() != "" {
			if _, err := sessMgr.VerifyVerdictToken(h.GetHeader().GetValue()); err != nil {
				t.Fatalf("signed verdict token failed verification: %v", err)
			}
			foundSignedToken = true
		}
	}
	if !foundSignedToken {
		t.Fatal("expected signed x-attest-verdict-token in OkHttpResponse headers")
	}
}
