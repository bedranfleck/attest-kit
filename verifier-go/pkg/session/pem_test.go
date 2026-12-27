package session_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/session"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestParseECPrivateKeyPEMFormats(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	// SEC 1 EC PRIVATE KEY
	sec1DER, err := x509.MarshalECPrivateKey(p256)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
	if parsed, err := session.ParseECPrivateKeyPEM(sec1PEM); err != nil || !parsed.Equal(p256) {
		t.Fatalf("ParseECPrivateKeyPEM SEC1 failed: %v", err)
	}

	// PKCS#8 PRIVATE KEY
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(p256)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pkcs8PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})
	if parsed, err := session.ParseECPrivateKeyPEM(pkcs8PEM); err != nil || !parsed.Equal(p256) {
		t.Fatalf("ParseECPrivateKeyPEM PKCS#8 failed: %v", err)
	}

	// Non-P-256 curve (P-384) and invalid PEM must be rejected.
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalECPrivateKey(p384)
	p384PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: p384DER})
	if _, err := session.ParseECPrivateKeyPEM(p384PEM); err == nil {
		t.Fatal("expected P-384 key to be rejected")
	}
	if _, err := session.ParseECPrivateKeyPEM([]byte("not-pem")); err == nil {
		t.Fatal("expected invalid PEM error")
	}
}

func TestVerdictTokenTypeConfusionAndManagerValidation(t *testing.T) {
	sk1, _ := session.GenerateDevKey("k1")
	sk2, _ := session.GenerateDevKey("k2")

	// Config validation errors.
	if _, err := session.NewManager(session.Config{Audience: "aud", ActiveKey: sk1}); err == nil {
		t.Fatal("expected missing issuer error")
	}
	if _, err := session.NewManager(session.Config{Issuer: "iss", ActiveKey: sk1}); err == nil {
		t.Fatal("expected missing audience error")
	}
	if _, err := session.NewManager(session.Config{Issuer: "iss", Audience: "aud"}); err == nil {
		t.Fatal("expected missing active key error")
	}

	mgr1, err := session.NewManager(session.Config{
		Issuer:     "https://attest.example.com",
		Audience:   "https://api.example.com",
		TTL:        2 * time.Hour, // clamped to MaxTTL
		ActiveKey:  sk1,
		VerifyKeys: []session.PublicKeyEntry{{KID: "k2", PublicKey: &sk2.PrivateKey.PublicKey}},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	tv := &verdict.TrustVerdict{
		Tier:        verdict.TierVerified,
		Provider:    verdict.ProviderIOSAppAttest,
		Environment: verdict.EnvProduction,
		KeyID:       "ios-key-1",
	}

	// Verdict token round-trip succeeds.
	vTok, err := mgr1.SignVerdictToken(tv)
	if err != nil {
		t.Fatalf("SignVerdictToken: %v", err)
	}
	gotTV, err := mgr1.VerifyVerdictToken(vTok)
	if err != nil || gotTV.KeyID != "ios-key-1" || gotTV.Tier != verdict.TierVerified {
		t.Fatalf("VerifyVerdictToken failed: tv=%+v err=%v", gotTV, err)
	}

	// Token type confusion MUST fail: session JWT cannot verify as verdict token and vice versa.
	sTok, _, err := mgr1.Issue(tv)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := mgr1.VerifyVerdictToken(sTok); err == nil {
		t.Fatal("expected session JWT to be rejected by VerifyVerdictToken")
	}
	if _, _, err := mgr1.Verify(vTok); err == nil {
		t.Fatal("expected verdict token to be rejected by Verify(session)")
	}

	// Audience mismatch rejected on verdict token.
	mgrOtherAud, _ := session.NewManager(session.Config{
		Issuer:     "https://attest.example.com",
		Audience:   "https://other.example.com",
		ActiveKey:  sk2,
		VerifyKeys: []session.PublicKeyEntry{{KID: "k1", PublicKey: &sk1.PrivateKey.PublicKey}},
	})
	if _, err := mgrOtherAud.VerifyVerdictToken(vTok); err == nil {
		t.Fatal("expected audience mismatch on VerifyVerdictToken")
	}
}

