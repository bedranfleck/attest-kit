package apple_test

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
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/apple"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

type cmsTestContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsTestSignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	Certificates asn1.RawValue     `asn1:"tag:0"`
	SignerInfos  []cmsTestSigner `asn1:"set"`
}

type cmsTestSigner struct {
	Version            int
	SID                int
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
}

func buildTestReceiptCMS(t *testing.T, signerCert *x509.Certificate, signerKey *ecdsa.PrivateKey, appID string, leafPub *ecdsa.PublicKey, env string, riskMetric int) []byte {
	t.Helper()
	pubPKIX, err := x509.MarshalPKIXPublicKey(leafPub)
	if err != nil {
		t.Fatalf("marshal pub: %v", err)
	}
	riskDER, err := asn1.Marshal(riskMetric)
	if err != nil {
		t.Fatalf("marshal risk: %v", err)
	}

	type attr struct {
		Type    int
		Version int
		Value   []byte
	}
	now := time.Now().UTC()
	attrs := []attr{
		{Type: 2, Version: 1, Value: []byte(appID)},
		{Type: 3, Version: 1, Value: pubPKIX},
		{Type: 4, Version: 1, Value: riskDER},
		{Type: 17, Version: 1, Value: []byte(env)},
		{Type: 19, Version: 1, Value: []byte(now.Add(-time.Minute).Format(time.RFC3339))},
		{Type: 21, Version: 1, Value: []byte(now.Add(24 * time.Hour).Format(time.RFC3339))},
	}

	var setBody []byte
	for _, a := range attrs {
		b, err := asn1.Marshal(a)
		if err != nil {
			t.Fatalf("marshal attr: %v", err)
		}
		setBody = append(setBody, b...)
	}
	payloadDER, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      setBody,
	})
	if err != nil {
		t.Fatalf("marshal payload set: %v", err)
	}

	digest := sha256.Sum256(payloadDER)
	sig, err := ecdsa.SignASN1(rand.Reader, signerKey, digest[:])
	if err != nil {
		t.Fatalf("sign CMS: %v", err)
	}

	encapOctet, _ := asn1.Marshal(payloadDER)
	digestAlgs, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true})

	sd := cmsTestSignedData{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{FullBytes: digestAlgs},
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      signerCert.Raw,
		},
		SignerInfos: []cmsTestSigner{
			{
				Version:            1,
				SID:                1,
				DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
				SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}},
				Signature:          sig,
			},
		},
	}
	sd.EncapContentInfo.ContentType = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	sd.EncapContentInfo.Content = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: encapOctet}

	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		t.Fatalf("marshal SignedData: %v", err)
	}
	ci := cmsTestContentInfo{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2},
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdDER},
	}
	out, err := asn1.Marshal(ci)
	if err != nil {
		t.Fatalf("marshal ContentInfo: %v", err)
	}
	return out
}

type fakeAppleReceiptClient struct {
	refreshedCMS []byte
}

func (f *fakeAppleReceiptClient) Refresh(_ context.Context, _ verdict.Environment, _ []byte) ([]byte, bool, error) {
	return f.refreshedCMS, false, nil
}

func TestAppleAttestReceiptSwapAndAssertion(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	// Create synthetic Apple Root CA + Intermediate CA.
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Apple App Attest Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)

	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Apple Intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, _ := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	interCert, _ := x509.ParseCertificate(interDER)

	// Device Secure Enclave keypair.
	devKeyPair, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	uncompressed := elliptic.Marshal(elliptic.P256(), devKeyPair.PublicKey.X, devKeyPair.PublicKey.Y)
	keyIDHash := sha256.Sum256(uncompressed)
	keyIDB64 := base64.RawURLEncoding.EncodeToString(keyIDHash[:])

	appID := "TEAM123456.com.example.wallet"
	rpHash := sha256.Sum256([]byte(appID))
	aaguid := [16]byte{'a', 'p', 'p', 'a', 't', 't', 'e', 's', 't', 0, 0, 0, 0, 0, 0, 0}

	// Build authData (32 rpIdHash + 1 flags(0x40) + 4 signCount(0) + 16 aaguid + 2 credLen(32) + 32 credId).
	authData := make([]byte, 87)
	copy(authData[0:32], rpHash[:])
	authData[32] = 0x40
	copy(authData[37:53], aaguid[:])
	binary.BigEndian.PutUint16(authData[53:55], 32)
	copy(authData[55:87], keyIDHash[:])

	clientDataHash, _ := canonical.AttestClientDataHash("test-nonce-12345")
	h := sha256.New()
	h.Write(authData)
	h.Write(clientDataHash[:])
	compositeNonce := h.Sum(nil)

	type nonceExt struct {
		Nonce []byte `asn1:"explicit,tag:1"`
	}
	nonceExtDER, _ := asn1.Marshal(nonceExt{Nonce: compositeNonce})

	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "App Attest Leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: apple.OIDAppAttestNonce, Value: nonceExtDER},
		},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &devKeyPair.PublicKey, interKey)

	validReceipt := buildTestReceiptCMS(t, interCert, interKey, appID, &devKeyPair.PublicKey, "Production", 1)

	attObj := map[string]any{
		"fmt":      "apple-appattest",
		"authData": authData,
		"attStmt": map[string]any{
			"x5c":     [][]byte{leafDER, interDER},
			"receipt": validReceipt,
		},
	}
	attCBOR, _ := cbor.Marshal(attObj)
	evJSON, _ := json.Marshal(apple.AttestEvidence{
		KeyID:             keyIDB64,
		AttestationObject: base64.RawURLEncoding.EncodeToString(attCBOR),
	})

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	verifier, err := apple.NewVerifier(apple.Config{
		AllowedAppIDs:  []string{appID},
		AttestRootPool: pool,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	// 1. Valid attestation succeeds.
	res, err := verifier.VerifyAttestation(ctx, appID, clientDataHash, evJSON)
	if err != nil {
		t.Fatalf("VerifyAttestation failed: %v", err)
	}
	if res.Verdict.Tier != verdict.TierVerified || res.Verdict.Environment != verdict.EnvProduction {
		t.Fatalf("unexpected verdict: %+v", res.Verdict)
	}

	// 2. BLOCKER-2 test: Swapping in a receipt bound to a DIFFERENT device public key MUST fail!
	otherDeviceKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	swappedReceipt := buildTestReceiptCMS(t, interCert, interKey, appID, &otherDeviceKey.PublicKey, "Production", 1)
	attObj["attStmt"].(map[string]any)["receipt"] = swappedReceipt
	swappedCBOR, _ := cbor.Marshal(attObj)
	swappedEv, _ := json.Marshal(apple.AttestEvidence{
		KeyID:             keyIDB64,
		AttestationObject: base64.RawURLEncoding.EncodeToString(swappedCBOR),
	})
	if _, err := verifier.VerifyAttestation(ctx, appID, clientDataHash, swappedEv); !errors.Is(err, apple.ErrInvalidReceipt) {
		t.Fatalf("expected receipt-swap bypass to be rejected with ErrInvalidReceipt, got %v", err)
	}

	// 3. Mode A Assertion: valid signature with signCount=1 succeeds; forged signature with signCount=0xFFFFFFFF fails.
	reqHash := sha256.Sum256([]byte("canonical-request"))
	assertAuth := make([]byte, 37)
	copy(assertAuth[0:32], rpHash[:])
	binary.BigEndian.PutUint32(assertAuth[33:37], 1)

	ah := sha256.New()
	ah.Write(assertAuth)
	ah.Write(reqHash[:])
	assertSig, _ := ecdsa.SignASN1(rand.Reader, devKeyPair, ah.Sum(nil))
	assertCBOR, _ := cbor.Marshal(map[string]any{
		"signature":         assertSig,
		"authenticatorData": assertAuth,
	})
	count, tv, err := verifier.VerifyAssertion(res.Key, reqHash, base64.RawURLEncoding.EncodeToString(assertCBOR))
	if err != nil || count != 1 || tv.Tier != verdict.TierVerified {
		t.Fatalf("VerifyAssertion failed: count=%d tv=%+v err=%v", count, tv, err)
	}

	// Forged high counter 0xFFFFFFFF with bad signature must fail before counter update.
	binary.BigEndian.PutUint32(assertAuth[33:37], 0xFFFFFFFF)
	badCBOR, _ := cbor.Marshal(map[string]any{
		"signature":         assertSig, // stale sig doesn't match 0xFFFFFFFF
		"authenticatorData": assertAuth,
	})
	if _, _, err := verifier.VerifyAssertion(res.Key, reqHash, base64.RawURLEncoding.EncodeToString(badCBOR)); err == nil {
		t.Fatal("expected forged 0xFFFFFFFF assertion to fail ECDSA check")
	}

	// 4. ReceiptWorker refresh raises RiskMetric=25 -> flags HIGH_KEY_CHURN (SUSPICIOUS).
	ks := store.NewMemoryDeviceKeyStore()
	res.Key.ReceiptNextRefreshAt = now.Add(-time.Minute)
	_ = ks.CreateKey(ctx, res.Key)
	highChurnReceipt := buildTestReceiptCMS(t, interCert, interKey, appID, &devKeyPair.PublicKey, "Production", 25)
	worker, err := apple.NewReceiptWorker(apple.ReceiptWorkerConfig{
		Verifier: verifier,
		Keys:     ks,
		Client:   &fakeAppleReceiptClient{refreshedCMS: highChurnReceipt},
	})
	if err != nil {
		t.Fatalf("NewReceiptWorker: %v", err)
	}
	if n := worker.RunOnce(ctx); n != 1 {
		t.Fatalf("expected 1 refreshed receipt, got %d", n)
	}
	updatedKey, _ := ks.GetKey(ctx, res.Key.KeyID)
	if updatedKey.RiskMetric != 25 {
		t.Fatalf("expected updated RiskMetric=25, got %d", updatedKey.RiskMetric)
	}
	// Next assertion now emits SUSPICIOUS + HIGH_KEY_CHURN.
	binary.BigEndian.PutUint32(assertAuth[33:37], 2)
	ah2 := sha256.New()
	ah2.Write(assertAuth)
	ah2.Write(reqHash[:])
	sig2, _ := ecdsa.SignASN1(rand.Reader, devKeyPair, ah2.Sum(nil))
	cbor2, _ := cbor.Marshal(map[string]any{"signature": sig2, "authenticatorData": assertAuth})
	_, tv2, err := verifier.VerifyAssertion(updatedKey, reqHash, base64.RawURLEncoding.EncodeToString(cbor2))
	if err != nil || tv2.Tier != verdict.TierSuspicious {
		t.Fatalf("expected SUSPICIOUS verdict after high churn, got tv=%+v err=%v", tv2, err)
	}
}
