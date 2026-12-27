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
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/apple"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

// buildSignedAttrsReceiptCMS builds a realistic RFC 5652 CMS SignedData receipt using
// signedAttrs (with OID 1.2.840.113549.1.9.4 messageDigest re-tagged as SET 0x31),
// matching how Apple's production App Attest servers sign receipts.
func buildSignedAttrsReceiptCMS(
	t *testing.T,
	signerCert *x509.Certificate,
	signerKey *ecdsa.PrivateKey,
	appID string,
	leafPub *ecdsa.PublicKey,
	env string,
	riskMetric int,
	corruptDigest bool,
) []byte {
	t.Helper()
	pubPKIX, _ := x509.MarshalPKIXPublicKey(leafPub)
	riskDER, _ := asn1.Marshal(riskMetric)
	now := time.Now().UTC()

	type attr struct {
		Type    int
		Version int
		Value   []byte
	}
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
		b, _ := asn1.Marshal(a)
		setBody = append(setBody, b...)
	}
	payloadDER, _ := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      setBody,
	})

	contentHash := sha256.Sum256(payloadDER)
	if corruptDigest {
		contentHash[0] ^= 0xFF
	}
	mdOctet, _ := asn1.Marshal(contentHash[:])
	mdSet, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mdOctet})

	type cmsAttr struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue
	}
	signedAttrElem, _ := asn1.Marshal(cmsAttr{
		Type:   asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}, // messageDigest
		Values: asn1.RawValue{FullBytes: mdSet},
	})

	// RFC 5652 Section 5.4: sign over universal SET (0x31) containing the signedAttrs bytes.
	setForSig, _ := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      signedAttrElem,
	})
	sigDigest := sha256.Sum256(setForSig)
	sig, _ := ecdsa.SignASN1(rand.Reader, signerKey, sigDigest[:])

	type cmsSignerWithAttrs struct {
		Version            int
		SID                int
		DigestAlgorithm    pkix.AlgorithmIdentifier
		SignedAttrs        asn1.RawValue `asn1:"tag:0"`
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          []byte
	}
	type cmsSD struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContentInfo struct {
			ContentType asn1.ObjectIdentifier
			Content     asn1.RawValue `asn1:"explicit,tag:0"`
		}
		Certificates asn1.RawValue      `asn1:"tag:0"`
		SignerInfos  []cmsSignerWithAttrs `asn1:"set"`
	}

	encapOctet, _ := asn1.Marshal(payloadDER)
	digestAlgs, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true})

	sd := cmsSD{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{FullBytes: digestAlgs},
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      signerCert.Raw,
		},
		SignerInfos: []cmsSignerWithAttrs{
			{
				Version:            1,
				SID:                1,
				DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
				SignedAttrs:        asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: signedAttrElem},
				SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}},
				Signature:          sig,
			},
		},
	}
	sd.EncapContentInfo.ContentType = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	sd.EncapContentInfo.Content = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: encapOctet}

	sdDER, _ := asn1.Marshal(sd)
	ci := cmsTestContentInfo{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2},
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdDER},
	}
	out, _ := asn1.Marshal(ci)
	return out
}

func TestAppleReceiptSignedAttrsAndWorkerAndInspect(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Apple Receipt Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)

	devKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	appID := "TEAM123456.com.example.app"
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	v, err := apple.NewVerifier(apple.Config{
		AllowedAppIDs:   []string{appID},
		AttestRootPool:  pool,
		ReceiptRootPool: pool,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	// 1. Valid CMS SignedData with signedAttrs (messageDigest) succeeds and extracts RiskMetric=7.
	cmsOK := buildSignedAttrsReceiptCMS(t, rootCert, rootKey, appID, &devKey.PublicKey, "Sandbox", 7, false)
	parsed, err := v.VerifyReceiptCMS(cmsOK, appID, &devKey.PublicKey, verdict.EnvSandbox)
	if err != nil || parsed.RiskMetric != 7 || parsed.Environment != verdict.EnvSandbox {
		t.Fatalf("expected valid signedAttrs receipt with RiskMetric=7, got parsed=%+v err=%v", parsed, err)
	}

	// 2. Corrupted messageDigest inside signedAttrs MUST fail.
	cmsBad := buildSignedAttrsReceiptCMS(t, rootCert, rootKey, appID, &devKey.PublicKey, "Sandbox", 7, true)
	if _, err := v.VerifyReceiptCMS(cmsBad, appID, &devKey.PublicKey, verdict.EnvSandbox); err == nil {
		t.Fatal("expected corrupted messageDigest to fail CMS verification")
	}

	// 3. ReceiptWorker imperative RefreshReceipt with 304 Not Modified keeps existing metric and reschedules.
	ks := store.NewMemoryDeviceKeyStore()
	pubPKIX, _ := x509.MarshalPKIXPublicKey(&devKey.PublicKey)
	_ = ks.CreateKey(ctx, &store.DeviceKey{
		KeyID:         "ios-key-1",
		Provider:      verdict.ProviderIOSAppAttest,
		AppID:         appID,
		Environment:   verdict.EnvSandbox,
		PublicKeyPKIX: pubPKIX,
		ReceiptCMS:    cmsOK,
		RiskMetric:    7,
	})
	notModClient := &notModifiedReceiptClient{}
	worker, err := apple.NewReceiptWorker(apple.ReceiptWorkerConfig{
		Verifier: v,
		Keys:     ks,
		Client:   notModClient,
	})
	if err != nil {
		t.Fatalf("NewReceiptWorker: %v", err)
	}
	res, err := worker.RefreshReceipt(ctx, "ios-key-1")
	if err != nil || res.RiskMetric != 7 {
		t.Fatalf("RefreshReceipt 304 failed: res=%+v err=%v", res, err)
	}

	// 4. InspectAttestation decodes synthetic CBOR attestation cleanly.
	authData := make([]byte, 87)
	authData[32] = 0x40
	copy(authData[37:53], []byte("appattestdevelop"))
	binary.BigEndian.PutUint16(authData[53:55], 32)
	cborRaw, _ := cbor.Marshal(map[string]any{
		"fmt":      "apple-appattest",
		"authData": authData,
		"attStmt": map[string]any{
			"x5c":     [][]byte{rootDER},
			"receipt": cmsOK,
		},
	})
	inspected, err := apple.InspectAttestation(cborRaw)
	if err != nil || inspected["format"] != "apple-appattest" || inspected["aaguid_raw"] != "appattestdevelop" {
		t.Fatalf("InspectAttestation unexpected output: %+v err=%v", inspected, err)
	}

	// 5. Verify AppleDataServerClient handles HTTP 200 and 304 via custom RoundTripper.
	var statusToReturn int = http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer devcheck-jwt" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if statusToReturn == http.StatusNotModified {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(cmsOK)))
	}))
	defer srv.Close()

	hc := srv.Client()
	origTransport := hc.Transport
	hc.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "http"
		cloned.URL.Host = srv.Listener.Addr().String()
		return origTransport.RoundTrip(cloned)
	})
	client := &apple.AppleDataServerClient{
		HTTPClient: hc,
		AuthToken:  func() (string, error) { return "devcheck-jwt", nil },
	}
	gotCMS, notMod, err := client.Refresh(ctx, verdict.EnvSandbox, cmsOK)
	if err != nil || notMod || len(gotCMS) != len(cmsOK) {
		t.Fatalf("AppleDataServerClient 200 failed: len=%d notMod=%v err=%v", len(gotCMS), notMod, err)
	}
	statusToReturn = http.StatusNotModified
	_, notMod, err = client.Refresh(ctx, verdict.EnvProduction, cmsOK)
	if err != nil || !notMod {
		t.Fatalf("AppleDataServerClient 304 failed: notMod=%v err=%v", notMod, err)
	}
}

type notModifiedReceiptClient struct{}

func (notModifiedReceiptClient) Refresh(context.Context, verdict.Environment, []byte) ([]byte, bool, error) {
	return nil, true, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
