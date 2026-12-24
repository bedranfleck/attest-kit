package androidkey_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/androidkey"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func wrapExplicit(tag int, inner []byte) []byte {
	b, _ := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tag,
		IsCompound: true,
		Bytes:      inner,
	})
	return b
}

func buildKeyDescriptionExt(
	t *testing.T,
	attVer int,
	secLevel int,
	challenge []byte,
	origin int,
	deviceLocked bool,
	bootState int,
	bootKey []byte,
	osPatch int,
	pkgName string,
	versionCode int64,
	sigDigest []byte,
) []byte {
	t.Helper()

	// Build softwareEnforced (tag 709 attestationApplicationId if pkgName != "").
	var swBody []byte
	if pkgName != "" {
		appID := androidkey.AttestationApplicationID{
			PackageInfos:     []androidkey.AttestationPackageInfo{{PackageName: []byte(pkgName), Version: versionCode}},
			SignatureDigests: [][]byte{sigDigest},
		}
		appIDDER, err := asn1.Marshal(appID)
		if err != nil {
			t.Fatalf("marshal appID: %v", err)
		}
		oct, _ := asn1.Marshal(appIDDER)
		swBody = append(swBody, wrapExplicit(709, oct)...)
	}
	swSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: swBody})

	// Build teeEnforced.
	var teeBody []byte
	// purpose [1] SET OF INTEGER { 2 (SIGN) }
	p2, _ := asn1.Marshal(androidkey.KMPurposeSign)
	pSet, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: p2})
	teeBody = append(teeBody, wrapExplicit(1, pSet)...)
	// algorithm [2] INTEGER 3 (EC)
	alg, _ := asn1.Marshal(androidkey.KMAlgorithmEC)
	teeBody = append(teeBody, wrapExplicit(2, alg)...)
	// digest [5] SET OF INTEGER { 4 (SHA-256) }
	d4, _ := asn1.Marshal(androidkey.KMDigestSHA256)
	dSet, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: d4})
	teeBody = append(teeBody, wrapExplicit(5, dSet)...)
	// ecCurve [10] INTEGER 1 (P-256)
	curve, _ := asn1.Marshal(androidkey.KMECCurveP256)
	teeBody = append(teeBody, wrapExplicit(10, curve)...)
	// origin [702] INTEGER
	orig, _ := asn1.Marshal(origin)
	teeBody = append(teeBody, wrapExplicit(702, orig)...)
	// rootOfTrust [704] SEQUENCE { verifiedBootKey, deviceLocked, verifiedBootState, verifiedBootHash }
	var rotBody []byte
	bkDER, _ := asn1.Marshal(bootKey)
	dlDER, _ := asn1.Marshal(deviceLocked)
	bsDER, _ := asn1.Marshal(asn1.Enumerated(bootState))
	bhDER, _ := asn1.Marshal([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	rotBody = append(rotBody, bkDER...)
	rotBody = append(rotBody, dlDER...)
	rotBody = append(rotBody, bsDER...)
	rotBody = append(rotBody, bhDER...)
	rotSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: rotBody})
	teeBody = append(teeBody, wrapExplicit(704, rotSeq)...)
	// osPatchLevel [706] INTEGER
	if osPatch > 0 {
		pl, _ := asn1.Marshal(osPatch)
		teeBody = append(teeBody, wrapExplicit(706, pl)...)
	}

	teeSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: teeBody})

	kd := androidkey.KeyDescription{
		AttestationVersion:       attVer,
		AttestationSecurityLevel: asn1.Enumerated(secLevel),
		KeymasterVersion:         41,
		KeymasterSecurityLevel:   asn1.Enumerated(secLevel),
		AttestationChallenge:     challenge,
		UniqueID:                 []byte{},
		SoftwareEnforced:         asn1.RawValue{FullBytes: swSeq},
		TEEEnforced:              asn1.RawValue{FullBytes: teeSeq},
	}
	kdDER, err := asn1.Marshal(kd)
	if err != nil {
		t.Fatalf("marshal KeyDescription: %v", err)
	}
	return kdDER
}

func TestAndroidKeyAttestationSecurityScenarios(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	currentPatch := now.Year()*100 + int(now.Month())

	// Synthetic Google Root CA + Intermediate keybox (serial 0x0a1b -> "a1b" without leading zero!).
	rootKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Google HW Attestation Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)

	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interSerial := big.NewInt(0x0a1b)
	interTmpl := &x509.Certificate{
		SerialNumber:          interSerial,
		Subject:               pkix.Name{CommonName: "Test Batch Keybox"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, _ := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	interCert, _ := x509.ParseCertificate(interDER)

	pkgName := "com.example.wallet"
	apkSigDigest := sha256.Sum256([]byte("release-apk-signing-cert"))
	apkSigHex := hex.EncodeToString(apkSigDigest[:])
	grapheneBootKey := sha256.Sum256([]byte("grapheneos-official-release-key"))
	grapheneBootKeyHex := hex.EncodeToString(grapheneBootKey[:])

	revocation := &androidkey.StaticRevocationList{Entries: map[string]string{}}
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	verifier, err := androidkey.NewVerifier(androidkey.Config{
		RootPool:   pool,
		Revocation: revocation,
		AllowedPackages: []androidkey.AllowedPackage{
			{PackageName: pkgName, MinVersionCode: 100, SigningCertDigests: []string{apkSigHex}},
		},
		AllowedVerifiedBootKeys: map[string]string{
			grapheneBootKeyHex: "grapheneos",
		},
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	makeEvidence := func(t *testing.T, extDER []byte) (*ecdsa.PrivateKey, string, json.RawMessage) {
		t.Helper()
		devKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "Android Keystore Key"},
			NotBefore:    time.Unix(0, 0), // Test OEM 1970 epoch quirk!
			NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
			ExtraExtensions: []pkix.Extension{
				{Id: androidkey.OIDAndroidKeyAttestation, Value: extDER},
			},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &devKey.PublicKey, interKey)
		if err != nil {
			t.Fatalf("create leaf: %v", err)
		}
		leafCert, _ := x509.ParseCertificate(leafDER)
		spkiHash := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
		keyID := base64.RawURLEncoding.EncodeToString(spkiHash[:])
		ev, _ := json.Marshal(androidkey.AttestEvidence{
			KeyID: keyID,
			CertChain: []string{
				base64.StdEncoding.EncodeToString(leafDER),
				base64.StdEncoding.EncodeToString(interDER),
				base64.StdEncoding.EncodeToString(rootDER),
			},
		})
		return devKey, keyID, ev
	}

	attestHash, _ := canonical.AttestClientDataHash("android-nonce-123")

	// 1. Valid StrongBox + Verified + API 26+ tag 709 -> VERIFIED + Mode A proof passes.
	stockBootKey := sha256.Sum256([]byte("stock-oem-boot-key"))
	extValid := buildKeyDescriptionExt(t, 4, androidkey.SecurityLevelStrongBox, attestHash[:],
		androidkey.KMOriginGenerated, true, androidkey.VerifiedBootVerified, stockBootKey[:],
		currentPatch, pkgName, 120, apkSigDigest[:])
	devKey, _, evValid := makeEvidence(t, extValid)

	res, err := verifier.VerifyAttestation(ctx, pkgName, attestHash, evValid)
	if err != nil {
		t.Fatalf("valid VerifyAttestation failed: %v", err)
	}
	if res.Verdict.Tier != verdict.TierVerified || res.Verdict.SecurityLevel != verdict.SecurityLevelStrongBox {
		t.Fatalf("unexpected verdict: %+v", res.Verdict)
	}

	// Sign a Mode A canonical string with ASN.1 DER SHA256withECDSA.
	canonStr := "attestkit-v1\nPOST\napi.example.com\n/v1/transfers\napplication/json\nhash\n\nch\nnonce\n\nandroid_key_attestation\n" + res.Key.KeyID
	dig := sha256.Sum256([]byte(canonStr))
	sigDER, _ := ecdsa.SignASN1(rand.Reader, devKey, dig[:])
	tvModeA, err := verifier.VerifyAssertion(ctx, res.Key, canonStr, base64.RawURLEncoding.EncodeToString(sigDER))
	if err != nil || tvModeA.Tier != verdict.TierVerified {
		t.Fatalf("Mode A VerifyAssertion failed: tv=%+v err=%v", tvModeA, err)
	}

	// 2. BLOCKER-5 test: Retroactively revoke intermediate keybox serial ("a1b") -> Mode A MUST fail!
	revocation.Entries["a1b"] = "REVOKED:KEY_COMPROMISE"
	if _, err := verifier.VerifyAssertion(ctx, res.Key, canonStr, base64.RawURLEncoding.EncodeToString(sigDER)); !errors.Is(err, androidkey.ErrRevokedKeybox) {
		t.Fatalf("expected retroactive revocation to return ErrRevokedKeybox, got %v", err)
	}
	delete(revocation.Entries, "a1b")

	// 3. BLOCKER-1 test: Imported key (origin=2) MUST be rejected!
	extImported := buildKeyDescriptionExt(t, 4, androidkey.SecurityLevelStrongBox, attestHash[:],
		2 /* KM_ORIGIN_IMPORTED */, true, androidkey.VerifiedBootVerified, stockBootKey[:],
		currentPatch, pkgName, 120, apkSigDigest[:])
	_, _, evImported := makeEvidence(t, extImported)
	if _, err := verifier.VerifyAttestation(ctx, pkgName, attestHash, evImported); !errors.Is(err, androidkey.ErrInvalidAttestation) {
		t.Fatalf("expected IMPORTED key origin to be rejected, got %v", err)
	}

	// 4. GrapheneOS allowlisted SelfSigned verifiedBootKey -> VERIFIED with ALLOWLISTED_CUSTOM_ROM.
	extGraphene := buildKeyDescriptionExt(t, 4, androidkey.SecurityLevelStrongBox, attestHash[:],
		androidkey.KMOriginGenerated, true, androidkey.VerifiedBootSelfSigned, grapheneBootKey[:],
		currentPatch, pkgName, 120, apkSigDigest[:])
	_, _, evGraphene := makeEvidence(t, extGraphene)
	resG, err := verifier.VerifyAttestation(ctx, pkgName, attestHash, evGraphene)
	if err != nil || resG.Verdict.Tier != verdict.TierVerified {
		t.Fatalf("expected allowlisted GrapheneOS SelfSigned to be VERIFIED, got res=%+v err=%v", resG, err)
	}

	// 5. API 24-25 Keymaster 2 (attestationVersion=1, no tag 709) -> capped at DEGRADED with MISSING_ATTESTATION_APP_ID.
	extKM2 := buildKeyDescriptionExt(t, 1, androidkey.SecurityLevelTrustedEnvironment, attestHash[:],
		androidkey.KMOriginGenerated, true, androidkey.VerifiedBootVerified, stockBootKey[:],
		currentPatch, "", 0, nil)
	_, _, evKM2 := makeEvidence(t, extKM2)
	resKM2, err := verifier.VerifyAttestation(ctx, pkgName, attestHash, evKM2)
	if err != nil || resKM2.Verdict.Tier != verdict.TierDegraded {
		t.Fatalf("expected Keymaster 2 without tag 709 to cap at DEGRADED, got res=%+v err=%v", resKM2, err)
	}
}
