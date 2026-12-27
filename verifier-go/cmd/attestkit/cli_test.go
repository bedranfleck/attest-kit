package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestPromMetricsHelpersAndDoctor(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := newPromMetrics(reg)
	m.RecordVerification(verdict.ProviderIOSAppAttest, verdict.ModeProof, verdict.TierVerified, nil, "POST /v1/pay", true)
	m.RecordVerification(verdict.ProviderAndroidKeyAttestation, verdict.ModeSession, verdict.TierDegraded, []string{"OUTDATED_SECURITY_PATCH"}, "GET /v1/feed", false)
	m.RecordCounterReject(verdict.ProviderIOSAppAttest)
	m.RecordReattestRequired(verdict.ProviderIOSAppAttest)

	mfs, err := reg.Gather()
	if err != nil || len(mfs) != 3 {
		t.Fatalf("expected 3 prometheus metric families, got %d err=%v", len(mfs), err)
	}

	if got := splitCSV(" a, b , ,c "); len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("unexpected splitCSV: %v", got)
	}
	bk := parseBootKeys("grapheneos=ABCD1234,deadbeef")
	if bk["abcd1234"] != "grapheneos" || bk["deadbeef"] != "custom_rom" {
		t.Fatalf("unexpected parseBootKeys: %v", bk)
	}

	// Write a temporary ES256 key PEM and verify runDoctor succeeds end-to-end.
	dir := t.TempDir()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	keyPath := filepath.Join(dir, "es256.pem")
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)

	policyPath := filepath.Join("..", "..", "..", "examples", "policy.mock.yaml")
	if err := runDoctor([]string{"--policy", policyPath, "--session-key", keyPath}); err != nil {
		t.Fatalf("runDoctor failed: %v", err)
	}
}
