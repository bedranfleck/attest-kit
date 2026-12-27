package playintegrity_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/playintegrity"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestGoogleAPIDecoderHTTPClassification(t *testing.T) {
	ctx := context.Background()
	var statusCode int
	var respPayload string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(respPayload))
	}))
	defer srv.Close()

	dec := &playintegrity.GoogleAPIDecoder{
		HTTPClient: srv.Client(),
		BaseURL:    srv.URL,
		AuthToken:  func(context.Context) (string, error) { return "gcp-token", nil },
	}

	// 1. HTTP 200 decodes TokenPayloadExternal cleanly.
	statusCode = http.StatusOK
	respPayload = `{"tokenPayloadExternal":{"requestDetails":{"requestPackageName":"com.example.app"}}}`
	out, err := dec.Decode(ctx, "com.example.app", sampleJWE)
	if err != nil || out.RequestDetails.RequestPackageName != "com.example.app" {
		t.Fatalf("expected 200 decode, got out=%+v err=%v", out, err)
	}

	// 2. HTTP 400 and 403 map strictly to ErrInvalidToken (NEVER ErrUpstreamUnavailable).
	for _, code := range []int{http.StatusBadRequest, http.StatusForbidden} {
		statusCode = code
		respPayload = `{"error":"invalid"}`
		_, err := dec.Decode(ctx, "com.example.app", sampleJWE)
		if !errors.Is(err, playintegrity.ErrInvalidToken) {
			t.Fatalf("HTTP %d should map to ErrInvalidToken, got %v", code, err)
		}
	}

	// 3. HTTP 429 and 503 map to ErrUpstreamUnavailable.
	for _, code := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		statusCode = code
		respPayload = `{"error":"quota"}`
		_, err := dec.Decode(ctx, "com.example.app", sampleJWE)
		if !errors.Is(err, playintegrity.ErrUpstreamUnavailable) {
			t.Fatalf("HTTP %d should map to ErrUpstreamUnavailable, got %v", code, err)
		}
	}
}

func TestPlayIntegrityVerdictBranches(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	pkg := "com.example.wallet"
	reqHash := "expectedRequestHashBase64UrlNoPad1234567890"

	makeBase := func() *playintegrity.TokenPayloadExternal {
		p := &playintegrity.TokenPayloadExternal{}
		p.RequestDetails.RequestPackageName = pkg
		p.RequestDetails.RequestHash = reqHash
		p.RequestDetails.TimestampMillis = strconv.FormatInt(now.UnixMilli(), 10)
		p.AppIntegrity.AppRecognitionVerdict = "PLAY_RECOGNIZED"
		p.AppIntegrity.PackageName = pkg
		p.AppIntegrity.VersionCode = "100"
		p.AppIntegrity.CertificateSha256 = []string{"certDigest1"}
		p.DeviceIntegrity.DeviceRecognitionVerdict = []string{"MEETS_DEVICE_INTEGRITY"}
		p.AccountDetails.AppLicensingVerdict = "LICENSED"
		return p
	}

	stub := &stubDecoder{}
	v, _ := playintegrity.NewVerifier(playintegrity.Config{
		Decoder: stub,
		AllowedApps: []playintegrity.AllowedApp{
			{
				PackageName:          pkg,
				MinVersionCode:       50,
				CertDigestsB64URL:    []string{"certDigest1"},
				RequireLicensed:      true,
				RequireStrongOnAPI33: true,
			},
		},
	})

	// 1. MEETS_DEVICE_INTEGRITY on API 34 with RequireStrongOnAPI33 -> DEGRADED + PLAY_GET_STRONG_INTEGRITY.
	p1 := makeBase()
	raw1, _ := json.Marshal(map[string]any{"sdkVersion": 34})
	_ = json.Unmarshal(raw1, &p1.DeviceIntegrity.DeviceAttributes)
	stub.payload = p1
	tv1, err := v.VerifyToken(ctx, pkg, reqHash, sampleJWE)
	if err != nil || tv1.Tier != verdict.TierDegraded || tv1.RemediationHint != verdict.RemediationPlayGetStrong {
		t.Fatalf("expected DEGRADED + PLAY_GET_STRONG_INTEGRITY, got %+v err=%v", tv1, err)
	}

	// 2. MEETS_BASIC_INTEGRITY only -> DEGRADED + PLAY_GET_INTEGRITY.
	p2 := makeBase()
	p2.DeviceIntegrity.DeviceRecognitionVerdict = []string{"MEETS_BASIC_INTEGRITY"}
	stub.payload = p2
	tv2, err := v.VerifyToken(ctx, pkg, reqHash, sampleJWE)
	if err != nil || tv2.Tier != verdict.TierDegraded || tv2.RemediationHint != verdict.RemediationPlayGetIntegrity {
		t.Fatalf("expected DEGRADED + PLAY_GET_INTEGRITY, got %+v err=%v", tv2, err)
	}

	// 3. MEETS_VIRTUAL_INTEGRITY -> SUSPICIOUS.
	p3 := makeBase()
	p3.DeviceIntegrity.DeviceRecognitionVerdict = []string{"MEETS_VIRTUAL_INTEGRITY"}
	stub.payload = p3
	tv3, err := v.VerifyToken(ctx, pkg, reqHash, sampleJWE)
	if err != nil || tv3.Tier != verdict.TierSuspicious {
		t.Fatalf("expected SUSPICIOUS on virtual device, got %+v err=%v", tv3, err)
	}

	// 4. UNLICENSED with RequireLicensed=true -> SUSPICIOUS + PLAY_GET_LICENSED.
	p4 := makeBase()
	p4.DeviceIntegrity.DeviceRecognitionVerdict = []string{"MEETS_STRONG_INTEGRITY"}
	p4.AccountDetails.AppLicensingVerdict = "UNLICENSED"
	stub.payload = p4
	tv4, err := v.VerifyToken(ctx, pkg, reqHash, sampleJWE)
	if err != nil || tv4.Tier != verdict.TierSuspicious || tv4.RemediationHint != verdict.RemediationPlayGetLicensed {
		t.Fatalf("expected SUSPICIOUS + PLAY_GET_LICENSED, got %+v err=%v", tv4, err)
	}

	// 5. recentDeviceActivity LEVEL_4 -> SUSPICIOUS.
	p5 := makeBase()
	p5.DeviceIntegrity.DeviceRecognitionVerdict = []string{"MEETS_STRONG_INTEGRITY"}
	rawAct, _ := json.Marshal(map[string]any{"deviceActivityLevel": "LEVEL_4"})
	_ = json.Unmarshal(rawAct, &p5.DeviceIntegrity.RecentDeviceActivity)
	stub.payload = p5
	tv5, err := v.VerifyToken(ctx, pkg, reqHash, sampleJWE)
	if err != nil || tv5.Tier != verdict.TierSuspicious {
		t.Fatalf("expected SUSPICIOUS on LEVEL_4 activity, got %+v err=%v", tv5, err)
	}

	// 6. Expired timestampMillis -> ErrInvalidToken.
	p6 := makeBase()
	p6.RequestDetails.TimestampMillis = strconv.FormatInt(now.Add(-10*time.Minute).UnixMilli(), 10)
	stub.payload = p6
	if _, err := v.VerifyToken(ctx, pkg, reqHash, sampleJWE); !errors.Is(err, playintegrity.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for stale timestamp, got %v", err)
	}
}
