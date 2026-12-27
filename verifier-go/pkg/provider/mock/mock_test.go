//go:build attestkit_mock

package mock_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/mock"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestMockVerifierAttestationAndAssertion(t *testing.T) {
	v, err := mock.New()
	if err != nil {
		t.Fatalf("mock.New: %v", err)
	}

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkixBytes, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixBytes}))

	// 1. Valid attestation with auto-derived key_id and simulated tier.
	evBytes, _ := json.Marshal(mock.AttestEvidence{
		PublicKeyPEM:  pemStr,
		SimulatedTier: verdict.TierDegraded,
	})
	devKey, tv, err := v.VerifyAttestation("com.example.app", evBytes)
	if err != nil {
		t.Fatalf("VerifyAttestation: %v", err)
	}
	if devKey.KeyID == "" || devKey.Environment != verdict.EnvMock || tv.Environment != verdict.EnvMock || tv.Tier != verdict.TierDegraded {
		t.Fatalf("unexpected attest output: key=%+v tv=%+v", devKey, tv)
	}

	// 2. Reject bad JSON, missing PEM, non-P256 key.
	if _, _, err := v.VerifyAttestation("com.example.app", []byte("{bad")); err == nil {
		t.Fatal("expected invalid JSON error")
	}
	if _, _, err := v.VerifyAttestation("com.example.app", []byte(`{"public_key_pem":"nope"}`)); err == nil {
		t.Fatal("expected invalid PEM error")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384PKIX, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	p384PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p384PKIX}))
	p384Ev, _ := json.Marshal(mock.AttestEvidence{PublicKeyPEM: p384PEM})
	if _, _, err := v.VerifyAttestation("com.example.app", p384Ev); err == nil {
		t.Fatal("expected non-P256 error")
	}

	// 3. Valid assertion + error branches.
	canonical := "POST\napi.example.com\n/v1/test"
	dig := sha256.Sum256([]byte(canonical))
	sig, _ := ecdsa.SignASN1(rand.Reader, priv, dig[:])
	proof := base64.RawURLEncoding.EncodeToString(sig)

	assertTV, err := v.VerifyAssertion(devKey, canonical, proof)
	if err != nil || assertTV.Environment != verdict.EnvMock {
		t.Fatalf("VerifyAssertion failed: tv=%+v err=%v", assertTV, err)
	}
	if _, err := v.VerifyAssertion(nil, canonical, proof); err == nil {
		t.Fatal("expected nil key error")
	}
	if _, err := v.VerifyAssertion(&store.DeviceKey{Provider: verdict.ProviderIOSAppAttest}, canonical, proof); err == nil {
		t.Fatal("expected wrong provider error")
	}
	if _, err := v.VerifyAssertion(devKey, canonical, "%%%not-b64%%%"); err == nil {
		t.Fatal("expected invalid base64 error")
	}
	if _, err := v.VerifyAssertion(devKey, canonical+"-tampered", proof); err == nil {
		t.Fatal("expected signature verification failure")
	}
}
