package androidkey_test

import (
	"testing"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/androidkey"
)

func TestEmbeddedGoogleAndroidRootPoolAndFingerprints(t *testing.T) {
	if _, err := androidkey.DefaultGoogleRootPool(); err != nil {
		t.Fatalf("DefaultGoogleRootPool: %v", err)
	}
	infos, err := androidkey.EmbeddedRootInfo()
	if err != nil {
		t.Fatalf("EmbeddedRootInfo: %v", err)
	}
	if len(infos) < 2 {
		t.Fatalf("expected at least 2 embedded Google Android roots, got %d", len(infos))
	}

	wantFPs := map[string]bool{
		"CEDB1CB6DC896AE5EC797348BCE9286753C2B38EE71CE0FBE34A9A1248800DFC": false, // RSA-4096 f92009e853b6b045 (2022-2042)
		"6D9DB4CE6C5C0B293166D08986E05774A8776CEB525D9E4329520DE12BA4BCC0": false, // ECDSA P-384 Key Attestation CA1 (2025-2035)
	}
	supportedCount := 0
	for _, info := range infos {
		if info.SupportedByGoX509 {
			supportedCount++
		}
		if _, ok := wantFPs[info.SHA256Fingerprint]; ok {
			wantFPs[info.SHA256Fingerprint] = true
		}
	}
	if supportedCount < 2 {
		t.Fatalf("expected at least 2 Go-x509-supported Google roots, got %d", supportedCount)
	}
	for fp, found := range wantFPs {
		if !found {
			t.Errorf("missing expected Google root fingerprint %s", fp)
		}
	}

	// Verify NewVerifier succeeds with default embedded Google root pool (nil RootPool).
	if _, err := androidkey.NewVerifier(androidkey.Config{
		AllowedPackages: []androidkey.AllowedPackage{
			{PackageName: "com.example.wallet"},
		},
	}); err != nil {
		t.Fatalf("NewVerifier with default Google roots failed: %v", err)
	}
}
