package apple_test

import (
	"testing"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/apple"
)

func TestEmbeddedAppleRootPoolsAndFingerprints(t *testing.T) {
	if _, err := apple.DefaultAttestRootPool(); err != nil {
		t.Fatalf("DefaultAttestRootPool: %v", err)
	}
	if _, err := apple.DefaultReceiptRootPool(); err != nil {
		t.Fatalf("DefaultReceiptRootPool: %v", err)
	}

	infos, err := apple.EmbeddedRootInfo()
	if err != nil {
		t.Fatalf("EmbeddedRootInfo: %v", err)
	}
	if len(infos) != 2 {
		t.Fatalf("expected 2 embedded Apple roots, got %d", len(infos))
	}

	const wantAppAttestFP = "1CB9823BA28BA6AD2D33A006941DE2AE4F513EF1D4E831B9F7E0FA7B6242C932"
	const wantRootG3FP = "63343ABFB89A6A03EBB57E9B3F5FA7BE7C4F5C756F3017B3A8C488C3653E9179"

	if infos[0].SHA256Fingerprint != wantAppAttestFP {
		t.Errorf("Apple App Attest Root fingerprint mismatch: got %s want %s", infos[0].SHA256Fingerprint, wantAppAttestFP)
	}
	if infos[1].SHA256Fingerprint != wantRootG3FP {
		t.Errorf("Apple Root CA G3 fingerprint mismatch: got %s want %s", infos[1].SHA256Fingerprint, wantRootG3FP)
	}

	// Verify NewVerifier succeeds with default embedded roots (nil pools).
	if _, err := apple.NewVerifier(apple.Config{
		AllowedAppIDs: []string{"TEAM123456.com.example.app"},
	}); err != nil {
		t.Fatalf("NewVerifier with default roots failed: %v", err)
	}
}
