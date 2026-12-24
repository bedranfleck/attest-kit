package session_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/session"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestSessionIssueVerifyRotationAndHardening(t *testing.T) {
	k1, err := session.GenerateDevKey("k1")
	if err != nil {
		t.Fatalf("GenerateDevKey k1: %v", err)
	}
	k2, err := session.GenerateDevKey("k2")
	if err != nil {
		t.Fatalf("GenerateDevKey k2: %v", err)
	}

	mgr, err := session.NewManager(session.Config{
		Issuer:    "https://attest.example.com",
		Audience:  "https://api.example.com",
		TTL:       10 * time.Minute,
		ActiveKey: k1,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	orig := &verdict.TrustVerdict{
		Tier:        verdict.TierVerified,
		Provider:    verdict.ProviderIOSAppAttest,
		Environment: verdict.EnvProduction,
		KeyID:       "devkey-1",
		AppID:       "TEAM123456.com.example.app",
		ReasonCodes: []string{},
	}

	tok1, _, err := mgr.Issue(orig)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	claims, tv, err := mgr.Verify(tok1)
	if err != nil {
		t.Fatalf("Verify tok1: %v", err)
	}
	if claims.Audience != "https://api.example.com" || tv.Tier != verdict.TierVerified {
		t.Fatalf("unexpected claims/verdict: %+v %+v", claims, tv)
	}

	// Rotate to k2 while retaining k1's public key -> tok1 still verifies, new tokens use k2.
	if err := mgr.RotateKey(k2, []session.PublicKeyEntry{{KID: "k1", PublicKey: &k1.PrivateKey.PublicKey}}); err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	if _, _, err := mgr.Verify(tok1); err != nil {
		t.Fatalf("expected tok1 to verify after rotation: %v", err)
	}

	jwksBytes, etag, err := mgr.JWKSJSON()
	if err != nil || etag == "" {
		t.Fatalf("JWKSJSON failed: err=%v etag=%q", err, etag)
	}
	var jwks session.JWKS
	if err := json.Unmarshal(jwksBytes, &jwks); err != nil || len(jwks.Keys) != 2 {
		t.Fatalf("expected 2 keys in JWKS, got %d err=%v", len(jwks.Keys), err)
	}

	// VerdictToken must NOT be accepted as a Mode B session JWT (typ confusion protection).
	vt, err := mgr.SignVerdictToken(orig)
	if err != nil {
		t.Fatalf("SignVerdictToken: %v", err)
	}
	if _, _, err := mgr.Verify(vt); !errors.Is(err, session.ErrInvalidToken) {
		t.Fatalf("expected VerdictToken to fail session Verify, got %v", err)
	}
	parsedVT, err := mgr.VerifyVerdictToken(vt)
	if err != nil || parsedVT.KeyID != "devkey-1" {
		t.Fatalf("VerifyVerdictToken failed: %+v err=%v", parsedVT, err)
	}

	// Inject jwk header -> must be rejected.
	parts := strings.Split(tok1, ".")
	badHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"attestkit+jwt","kid":"k1","jwk":{"kty":"EC"}}`))
	if _, _, err := mgr.Verify(badHdr + "." + parts[1] + "." + parts[2]); err == nil {
		t.Fatal("expected token with jwk header to be rejected")
	}
}
