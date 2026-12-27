package androidkey_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/androidkey"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestSWRRevocationCacheLifecycleAndFailClosed(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	var failUpstream atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if failUpstream.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=1")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"entries": {
				"00a1b2": {"status": "REVOKED", "reason": "KEY_COMPROMISE"},
				"deadbeef": {"status": "SUSPENDED", "reason": "SOFTWARE_FLAW"},
				"cafe": {"status": "OK", "reason": "NONE"}
			}
		}`))
	}))
	defer srv.Close()

	cache := androidkey.NewSWRRevocationCache(srv.URL, 50*time.Millisecond, srv.Client())
	if cache.CacheAge() != -1 {
		t.Fatalf("expected CacheAge=-1 before first fetch, got %v", cache.CacheAge())
	}

	// 1. Cold fetch loads entries and normalizes leading zeros ("00a1b2" -> "a1b2").
	revoked, ser, reason, err := cache.IsRevoked(ctx, []string{"0a1b2"})
	if err != nil || !revoked || ser != "a1b2" || reason != "REVOKED:KEY_COMPROMISE" {
		t.Fatalf("expected 0a1b2 revoked, got revoked=%v ser=%q reason=%q err=%v", revoked, ser, reason, err)
	}
	if cache.CacheAge() < 0 {
		t.Fatalf("expected non-negative CacheAge after fetch, got %v", cache.CacheAge())
	}

	// 2. Clean serial and "OK" status serial are NOT flagged as revoked; served from cache (no second hit).
	revoked, _, _, err = cache.IsRevoked(ctx, []string{"cafe", "123456"})
	if err != nil || revoked {
		t.Fatalf("expected clean serials to pass, got revoked=%v err=%v", revoked, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cached hit without extra upstream fetch, got %d hits", hits.Load())
	}

	// 3. Past max-age + maxStaleTTL while upstream fails -> MUST fail closed with error.
	failUpstream.Store(true)
	time.Sleep(1100 * time.Millisecond)
	if _, _, _, err := cache.IsRevoked(ctx, []string{"123456"}); err == nil {
		t.Fatal("expected SWRRevocationCache to fail closed after max_stale_ttl when upstream returns 500")
	}
}

func TestAndroidKeyEdgeBranchesAndInspectCertChain(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	rootKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)

	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x10),
		Subject:               pkix.Name{CommonName: "Test Inter"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, _ := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	interCert, _ := x509.ParseCertificate(interDER)

	pkg := "com.example.wallet"
	apkSig := sha256.Sum256([]byte("apk-cert"))
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	staticRev := &androidkey.StaticRevocationList{Entries: map[string]string{}}
	if staticRev.CacheAge() != 0 {
		t.Fatalf("expected static CacheAge=0")
	}

	v, err := androidkey.NewVerifier(androidkey.Config{
		RootPool:   pool,
		Revocation: staticRev,
		AllowedPackages: []androidkey.AllowedPackage{
			{PackageName: pkg, MinVersionCode: 100, SigningCertDigests: []string{hex.EncodeToString(apkSig[:])}},
		},
		MaxPatchAgeMonths: 6,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	attestHash, _ := canonical.AttestClientDataHash("edge-nonce-123")
	bootKey := sha256.Sum256([]byte("unlisted-rom-boot-key"))

	makeLeaf := func(extDER []byte, isCA bool) ([]byte, string) {
		dk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Android Keystore Key"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			BasicConstraintsValid: isCA,
			IsCA:                  isCA,
			ExtraExtensions:       []pkix.Extension{{Id: androidkey.OIDAndroidKeyAttestation, Value: extDER}},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, interCert, &dk.PublicKey, interKey)
		c, _ := x509.ParseCertificate(der)
		h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		return der, base64.RawURLEncoding.EncodeToString(h[:])
	}

	// 1. Unlocked bootloader + untrusted SelfSigned + outdated patch (202201) + old versionCode (50 < 100) -> SUSPICIOUS.
	extSus := buildKeyDescriptionExt(t, 4, androidkey.SecurityLevelTrustedEnvironment, attestHash[:],
		androidkey.KMOriginGenerated, false, androidkey.VerifiedBootSelfSigned, bootKey[:],
		202201, pkg, 50, apkSig[:])
	leafDER, keyID := makeLeaf(extSus, false)
	evJSON, _ := json.Marshal(androidkey.AttestEvidence{
		KeyID:     keyID,
		CertChain: []string{base64.StdEncoding.EncodeToString(leafDER), base64.StdEncoding.EncodeToString(interDER)},
	})
	res, err := v.VerifyAttestation(ctx, pkg, attestHash, evJSON)
	if err != nil {
		t.Fatalf("VerifyAttestation: %v", err)
	}
	if res.Verdict.Tier != verdict.TierSuspicious {
		t.Fatalf("expected SUSPICIOUS, got %+v", res.Verdict)
	}

	// 2. InspectCertChain decodes the leaf cert cleanly.
	inspected, err := androidkey.InspectCertChain(leafDER)
	if err != nil {
		t.Fatalf("InspectCertChain: %v", err)
	}
	if inspected["attestation_version"] != 4 || inspected["has_app_id_tag_709"] != true {
		t.Fatalf("unexpected InspectCertChain output: %+v", inspected)
	}

	// 3. Leaf with IsCA=true MUST be rejected.
	caLeafDER, caKeyID := makeLeaf(extSus, true)
	caEv, _ := json.Marshal(androidkey.AttestEvidence{
		KeyID:     caKeyID,
		CertChain: []string{base64.StdEncoding.EncodeToString(caLeafDER), base64.StdEncoding.EncodeToString(interDER)},
	})
	if _, err := v.VerifyAttestation(ctx, pkg, attestHash, caEv); !errors.Is(err, androidkey.ErrInvalidAttestation) {
		t.Fatalf("expected IsCA leaf to be rejected, got %v", err)
	}

	// 4. Software security level MUST be rejected.
	extSW := buildKeyDescriptionExt(t, 4, androidkey.SecurityLevelSoftware, attestHash[:],
		androidkey.KMOriginGenerated, true, androidkey.VerifiedBootVerified, bootKey[:],
		now.Year()*100+int(now.Month()), pkg, 150, apkSig[:])
	swLeafDER, swKeyID := makeLeaf(extSW, false)
	swEv, _ := json.Marshal(androidkey.AttestEvidence{
		KeyID:     swKeyID,
		CertChain: []string{base64.StdEncoding.EncodeToString(swLeafDER), base64.StdEncoding.EncodeToString(interDER)},
	})
	if _, err := v.VerifyAttestation(ctx, pkg, attestHash, swEv); !errors.Is(err, androidkey.ErrInvalidAttestation) {
		t.Fatalf("expected Software security level to be rejected, got %v", err)
	}
}
