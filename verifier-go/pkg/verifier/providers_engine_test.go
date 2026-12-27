package verifier_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/challenge"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/androidkey"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/apple"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/playintegrity"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/session"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verifier"
)

type stubPIDecoder struct {
	payload *playintegrity.TokenPayloadExternal
	err     error
}

func (s *stubPIDecoder) Decode(_ context.Context, _, _ string) (*playintegrity.TokenPayloadExternal, error) {
	return s.payload, s.err
}

type recordingMetrics struct {
	verifications int
	counterReject int
	reattests     int
}

func (r *recordingMetrics) RecordVerification(verdict.Provider, verdict.Mode, verdict.Tier, []string, string, bool) {
	r.verifications++
}
func (r *recordingMetrics) RecordCounterReject(verdict.Provider)   { r.counterReject++ }
func (r *recordingMetrics) RecordReattestRequired(verdict.Provider) { r.reattests++ }

func TestEngineMultiProviderPlayIntegrityAndroidKeyAndSessionRateLimit(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	pkg := "com.example.wallet"

	spent := store.NewMemorySpentNonceStore()
	keys := store.NewMemoryDeviceKeyStore()
	chMgr, _ := challenge.NewManager([]byte("0123456789abcdef0123456789abcdef"), 2*time.Minute, spent)
	sk, _ := session.GenerateDevKey("k1")
	sessMgr, _ := session.NewManager(session.Config{
		Issuer:    "https://attest.example.com",
		Audience:  "https://api.example.com",
		TTL:       15 * time.Minute,
		ActiveKey: sk,
	})

	piStub := &stubPIDecoder{}
	piVerifier, err := playintegrity.NewVerifier(playintegrity.Config{
		Decoder:     piStub,
		AllowedApps: []playintegrity.AllowedApp{{PackageName: pkg}},
	})
	if err != nil {
		t.Fatalf("playintegrity.NewVerifier: %v", err)
	}
	akVerifier, err := androidkey.NewVerifier(androidkey.Config{
		Revocation:      &androidkey.StaticRevocationList{Entries: map[string]string{}},
		AllowedPackages: []androidkey.AllowedPackage{{PackageName: pkg}},
	})
	if err != nil {
		t.Fatalf("androidkey.NewVerifier: %v", err)
	}

	metrics := &recordingMetrics{}
	eng, err := verifier.New(verifier.Config{
		Challenges:               chMgr,
		Sessions:                 sessMgr,
		Keys:                     keys,
		PlayIntegrity:            piVerifier,
		AndroidKey:               akVerifier,
		Metrics:                  metrics,
		MaxSessionsPerKeyPerHour: 1,
		DefaultPlayPackageName:   pkg,
	})
	if err != nil {
		t.Fatalf("verifier.New: %v", err)
	}

	const sampleJWE = "eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIn0.encKey12345.iv12345.ciphertext12345.tag12345"

	// 1. Play Integrity /v1/attest succeeds and mints Mode B session token.
	attCh, _ := eng.IssueChallenge(challenge.PurposeAttest, verdict.ProviderAndroidPlayIntegrity, "")
	attHash, _ := canonical.AttestClientDataHash(attCh.Nonce)
	p := &playintegrity.TokenPayloadExternal{}
	p.RequestDetails.RequestPackageName = pkg
	p.RequestDetails.RequestHash = base64.RawURLEncoding.EncodeToString(attHash[:])
	p.RequestDetails.TimestampMillis = strconv.FormatInt(now.UnixMilli(), 10)
	p.AppIntegrity.AppRecognitionVerdict = "PLAY_RECOGNIZED"
	p.AppIntegrity.PackageName = pkg
	p.DeviceIntegrity.DeviceRecognitionVerdict = []string{"MEETS_STRONG_INTEGRITY"}
	piStub.payload = p

	evRaw, _ := json.Marshal(playintegrity.AttestEvidence{IntegrityToken: sampleJWE})
	attOut, errRes := eng.Attest(ctx, verifier.AttestRequest{
		Provider:     verdict.ProviderAndroidPlayIntegrity,
		ChallengeID:  attCh.ChallengeID,
		Nonce:        attCh.Nonce,
		AppID:        pkg,
		IssueSession: true,
		Evidence:     evRaw,
	})
	if errRes != nil || attOut.Verdict.Tier != verdict.TierVerified || attOut.SessionToken == "" {
		t.Fatalf("Play Integrity Attest failed: out=%+v err=%+v", attOut, errRes)
	}

	// 2. Play Integrity Mode A upstream outage -> UPSTREAM_FAIL_OPEN allowed ONLY when route sets allow_fail_open=true.
	piStub.err = playintegrity.ErrUpstreamUnavailable
	chOutage1, _ := eng.IssueChallenge(challenge.PurposeAssert, verdict.ProviderAndroidPlayIntegrity, "")
	hdrs1 := http.Header{
		"X-Attest-Version":      {"1"},
		"X-Attest-Mode":         {"proof"},
		"X-Attest-Provider":     {"android_play_integrity"},
		"X-Attest-Challenge-Id": {chOutage1.ChallengeID},
		"X-Attest-Nonce":        {chOutage1.Nonce},
		"X-Attest-Proof":        {sampleJWE},
	}
	failClosedRoute := &verdict.RoutePolicy{
		Match:            "POST /v1/transfers",
		Enforcement:      verdict.EnforcementEnforce,
		Mode:             verdict.ModeProof,
		AllowedProviders: []verdict.Provider{verdict.ProviderAndroidPlayIntegrity},
		MinTier:          verdict.TierDegraded,
		AllowFailOpen:    false,
	}
	resClosed := eng.VerifyRequest(ctx, verifier.RequestInput{
		Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/transfers", Headers: hdrs1,
	}, failClosedRoute, true)
	if resClosed.Allowed || resClosed.Status != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when allow_fail_open=false, got %+v", resClosed)
	}

	chOutage2, _ := eng.IssueChallenge(challenge.PurposeAssert, verdict.ProviderAndroidPlayIntegrity, "")
	hdrs2 := hdrs1.Clone()
	hdrs2.Set("X-Attest-Challenge-Id", chOutage2.ChallengeID)
	hdrs2.Set("X-Attest-Nonce", chOutage2.Nonce)
	failOpenRoute := *failClosedRoute
	failOpenRoute.AllowFailOpen = true
	resOpen := eng.VerifyRequest(ctx, verifier.RequestInput{
		Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/transfers", Headers: hdrs2,
	}, &failOpenRoute, true)
	if !resOpen.Allowed || resOpen.Verdict.Tier != verdict.TierUpstreamFailOpen {
		t.Fatalf("expected allowed UPSTREAM_FAIL_OPEN when allow_fail_open=true, got %+v", resOpen)
	}

	// 3. Unknown android_key_attestation key_id -> 401 REATTEST_REQUIRED + increments metric.
	chUnknown, _ := eng.IssueChallenge(challenge.PurposeAssert, verdict.ProviderAndroidKeyAttestation, "missing-key")
	resUnknown := eng.VerifyRequest(ctx, verifier.RequestInput{
		Method:        "POST",
		Host:          "api.example.com",
		RawRequestURI: "/v1/transfers",
		Headers: http.Header{
			"X-Attest-Version":      {"1"},
			"X-Attest-Mode":         {"proof"},
			"X-Attest-Provider":     {"android_key_attestation"},
			"X-Attest-Key-Id":       {"missing-key"},
			"X-Attest-Challenge-Id": {chUnknown.ChallengeID},
			"X-Attest-Nonce":        {chUnknown.Nonce},
			"X-Attest-Proof":        {"c2ln"},
		},
	}, &verdict.RoutePolicy{
		Match:            "POST /v1/transfers",
		Enforcement:      verdict.EnforcementEnforce,
		Mode:             verdict.ModeProof,
		AllowedProviders: []verdict.Provider{verdict.ProviderAndroidKeyAttestation},
		MinTier:          verdict.TierVerified,
	}, true)
	if resUnknown.Allowed || resUnknown.ErrorCode != verdict.ErrCodeReattestRequired || metrics.reattests != 1 {
		t.Fatalf("expected REATTEST_REQUIRED and metric=1, got res=%+v reattests=%d", resUnknown, metrics.reattests)
	}

	// 4. Register an AndroidKey in store -> MintSession succeeds once, then 2nd call hits 429 RATE_LIMITED.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkixBytes, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	keyID := "ak-key-1"
	_ = keys.CreateKey(ctx, &store.DeviceKey{
		KeyID:              keyID,
		Provider:           verdict.ProviderAndroidKeyAttestation,
		AppID:              pkg,
		Environment:        verdict.EnvProduction,
		PublicKeyPKIX:      pkixBytes,
		SecurityLevel:      verdict.SecurityLevelStrongBox,
		AttestationVersion: 4,
	})

	signSessionReq := func() verifier.RequestInput {
		ch, _ := eng.IssueChallenge(challenge.PurposeAssert, verdict.ProviderAndroidKeyAttestation, keyID)
		canon, _ := canonical.Build(canonical.RequestInput{
			Method: "POST", Host: "api.example.com", RawPathAndQuery: "/v1/sessions",
			ContentType: "application/json", ChallengeID: ch.ChallengeID, Nonce: ch.Nonce,
			Provider: string(verdict.ProviderAndroidKeyAttestation), KeyID: keyID,
		})
		dig := sha256.Sum256([]byte(canon.CanonicalString))
		sig, _ := ecdsa.SignASN1(rand.Reader, priv, dig[:])
		return verifier.RequestInput{
			Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/sessions", ContentType: "application/json",
			Headers: http.Header{
				"X-Attest-Version":      {"1"},
				"X-Attest-Mode":         {"proof"},
				"X-Attest-Provider":     {"android_key_attestation"},
				"X-Attest-Key-Id":       {keyID},
				"X-Attest-Challenge-Id": {ch.ChallengeID},
				"X-Attest-Nonce":        {ch.Nonce},
				"X-Attest-Proof":        {base64.RawURLEncoding.EncodeToString(sig)},
			},
		}
	}

	tok1, _, _, errMint1 := eng.MintSession(ctx, signSessionReq())
	if errMint1 != nil || tok1 == "" {
		t.Fatalf("first MintSession failed: tok=%q err=%+v", tok1, errMint1)
	}
	_, _, _, errMint2 := eng.MintSession(ctx, signSessionReq())
	if errMint2 == nil || errMint2.Status != http.StatusTooManyRequests || errMint2.Code != verdict.ErrCodeRateLimited {
		t.Fatalf("expected 429 RATE_LIMITED on 2nd MintSession, got %+v", errMint2)
	}
}

func TestEngineEdgeCasesModeBAndValidation(t *testing.T) {
	ctx := context.Background()
	spent := store.NewMemorySpentNonceStore()
	keys := store.NewMemoryDeviceKeyStore()
	chMgr, _ := challenge.NewManager([]byte("0123456789abcdef0123456789abcdef"), 2*time.Minute, spent)
	sk, _ := session.GenerateDevKey("k1")
	sessMgr, _ := session.NewManager(session.Config{
		Issuer:    "https://attest.example.com",
		Audience:  "https://api.example.com",
		TTL:       15 * time.Minute,
		ActiveKey: sk,
	})

	// Use default NoopMetrics to cover noop methods too.
	eng, err := verifier.New(verifier.Config{
		Challenges: chMgr,
		Sessions:   sessMgr,
		Keys:       keys,
	})
	if err != nil {
		t.Fatalf("verifier.New: %v", err)
	}

	// JWKSJSON works and returns ETag.
	body, etag, err := eng.JWKSJSON()
	if err != nil || len(body) == 0 || etag == "" {
		t.Fatalf("JWKSJSON failed: body=%d etag=%q err=%v", len(body), etag, err)
	}

	// Attest missing fields & ErrorResult.Error().
	_, errRes := eng.Attest(ctx, verifier.AttestRequest{})
	if errRes == nil || errRes.Error() == "" || errRes.Status != http.StatusBadRequest {
		t.Fatalf("expected 400 error for empty AttestRequest, got %+v", errRes)
	}

	// Attest unconfigured providers -> 403 PROVIDER_NOT_ALLOWED.
	for _, prov := range []verdict.Provider{
		verdict.ProviderIOSAppAttest,
		verdict.ProviderAndroidKeyAttestation,
		verdict.ProviderAndroidPlayIntegrity,
	} {
		ch, _ := eng.IssueChallenge(challenge.PurposeAttest, prov, "")
		_, er := eng.Attest(ctx, verifier.AttestRequest{
			Provider:    prov,
			ChallengeID: ch.ChallengeID,
			Nonce:       ch.Nonce,
			AppID:       "com.example.app",
			Evidence:    json.RawMessage(`{}`),
		})
		if er == nil || er.Status != http.StatusForbidden || er.Code != verdict.ErrCodeProviderNotAllowed {
			t.Fatalf("provider %s unconfigured expected 403, got %+v", prov, er)
		}
	}

	// Mode B: valid session token, missing session token, tampered session token.
	sessRoute := &verdict.RoutePolicy{
		Match:            "GET /v1/feed",
		Enforcement:      verdict.EnforcementEnforce,
		Mode:             verdict.ModeSession,
		AllowedProviders: []verdict.Provider{verdict.ProviderIOSAppAttest},
		MinTier:          verdict.TierDegraded,
	}
	goodTok, _, _ := sessMgr.Issue(&verdict.TrustVerdict{
		Tier:        verdict.TierVerified,
		Provider:    verdict.ProviderIOSAppAttest,
		Environment: verdict.EnvProduction,
		KeyID:       "ios-key-1",
	})
	resOK := eng.VerifyRequest(ctx, verifier.RequestInput{
		Method: "GET", Host: "api.example.com", RawRequestURI: "/v1/feed",
		Headers: http.Header{"X-Attest-Mode": {"session"}, "X-Attest-Session": {goodTok}},
	}, sessRoute, true)
	if !resOK.Allowed || resOK.Status != http.StatusOK {
		t.Fatalf("expected Mode B allow, got %+v", resOK)
	}

	resMissing := eng.VerifyRequest(ctx, verifier.RequestInput{
		Method: "GET", Host: "api.example.com", RawRequestURI: "/v1/feed",
		Headers: http.Header{"X-Attest-Mode": {"session"}},
	}, sessRoute, true)
	if resMissing.Allowed || resMissing.ErrorCode != verdict.ErrCodeMissingProof {
		t.Fatalf("expected missing session proof, got %+v", resMissing)
	}

	resBadTok := eng.VerifyRequest(ctx, verifier.RequestInput{
		Method: "GET", Host: "api.example.com", RawRequestURI: "/v1/feed",
		Headers: http.Header{"X-Attest-Mode": {"session"}, "X-Attest-Session": {"not-a-jwt"}},
	}, sessRoute, true)
	if resBadTok.Allowed || resBadTok.ErrorCode != verdict.ErrCodeInvalidProof {
		t.Fatalf("expected invalid session proof, got %+v", resBadTok)
	}

	// Mode A validation errors: bad version, invalid provider, disallowed provider,
	// bind_authorization missing, missing headers, bad Play Integrity JWE, replayed challenge, body too large.
	proofRoute := &verdict.RoutePolicy{
		Match:             "POST /v1/pay",
		Enforcement:       verdict.EnforcementEnforce,
		Mode:              verdict.ModeProof,
		AllowedProviders:  []verdict.Provider{verdict.ProviderAndroidPlayIntegrity},
		BindAuthorization: true,
		MinTier:           verdict.TierVerified,
		MaxBodyBytes:      16,
	}

	cases := []struct {
		name     string
		in       verifier.RequestInput
		wantCode verdict.ErrorCode
	}{
		{
			name: "body_too_large",
			in: verifier.RequestInput{
				Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/pay",
				RawBody: make([]byte, 32),
				Headers: http.Header{"X-Attest-Mode": {"proof"}},
			},
			wantCode: verdict.ErrCodePayloadTooLarge,
		},
		{
			name: "bad_version",
			in: verifier.RequestInput{
				Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/pay",
				Headers: http.Header{"X-Attest-Mode": {"proof"}, "X-Attest-Version": {"99"}},
			},
			wantCode: verdict.ErrCodeInvalidProof,
		},
		{
			name: "invalid_provider",
			in: verifier.RequestInput{
				Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/pay",
				Headers: http.Header{"X-Attest-Mode": {"proof"}, "X-Attest-Provider": {"bogus"}},
			},
			wantCode: verdict.ErrCodeInvalidProof,
		},
		{
			name: "disallowed_provider",
			in: verifier.RequestInput{
				Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/pay",
				Headers: http.Header{"X-Attest-Mode": {"proof"}, "X-Attest-Provider": {"ios_app_attest"}},
			},
			wantCode: verdict.ErrCodeProviderNotAllowed,
		},
		{
			name: "missing_auth_bound",
			in: verifier.RequestInput{
				Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/pay",
				Headers: http.Header{"X-Attest-Mode": {"proof"}, "X-Attest-Provider": {"android_play_integrity"}},
			},
			wantCode: verdict.ErrCodeInvalidProof,
		},
		{
			name: "missing_proof_headers",
			in: verifier.RequestInput{
				Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/pay",
				Headers: http.Header{
					"X-Attest-Mode":       {"proof"},
					"X-Attest-Provider":   {"android_play_integrity"},
					"X-Attest-Auth-Bound": {"1"},
				},
			},
			wantCode: verdict.ErrCodeMissingProof,
		},
		{
			name: "invalid_jwe_prevalidate",
			in: verifier.RequestInput{
				Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/pay",
				Headers: http.Header{
					"X-Attest-Mode":         {"proof"},
					"X-Attest-Provider":     {"android_play_integrity"},
					"X-Attest-Auth-Bound":   {"1"},
					"X-Attest-Challenge-Id": {"ch1"},
					"X-Attest-Nonce":        {"nonce1"},
					"X-Attest-Proof":        {"not-a-5-segment-jwe"},
				},
			},
			wantCode: verdict.ErrCodeInvalidProof,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := eng.VerifyRequest(ctx, tc.in, proofRoute, true)
			if res.Allowed || res.ErrorCode != tc.wantCode {
				t.Fatalf("%s: expected error %s, got allowed=%v code=%s status=%d msg=%s", tc.name, tc.wantCode, res.Allowed, res.ErrorCode, res.Status, res.ErrorMessage)
			}
		})
	}

	// Engine without Sessions manager returns 500 on Mode B and 503 on MintSession.
	engNoSess, _ := verifier.New(verifier.Config{Challenges: chMgr, Keys: keys})
	if jwks, etag, err := engNoSess.JWKSJSON(); err != nil || string(jwks) != `{"keys":[]}` || etag != `"empty"` {
		t.Fatalf("expected empty JWKS without session manager, got %s %s %v", string(jwks), etag, err)
	}
	if _, _, _, er := engNoSess.MintSession(ctx, verifier.RequestInput{}); er == nil || er.Status != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 MintSession without session manager, got %+v", er)
	}
	resNoSess := engNoSess.VerifyRequest(ctx, verifier.RequestInput{
		Method: "GET", Host: "api.example.com", RawRequestURI: "/v1/feed",
		Headers: http.Header{"X-Attest-Mode": {"session"}, "X-Attest-Session": {goodTok}},
	}, sessRoute, true)
	if resNoSess.Allowed || resNoSess.Status != http.StatusInternalServerError {
		t.Fatalf("expected 500 Mode B without session manager, got %+v", resNoSess)
	}
}

func TestEngineAppleModeAAndCounterReplay(t *testing.T) {
	ctx := context.Background()
	const appID = "TEAM123456.com.example.wallet"

	spent := store.NewMemorySpentNonceStore()
	keys := store.NewMemoryDeviceKeyStore()
	chMgr, _ := challenge.NewManager([]byte("0123456789abcdef0123456789abcdef"), time.Minute, spent)

	appleVerifier, err := apple.NewVerifier(apple.Config{
		AllowedAppIDs: []string{appID},
	})
	if err != nil {
		t.Fatalf("apple.NewVerifier: %v", err)
	}
	metrics := &recordingMetrics{}
	eng, err := verifier.New(verifier.Config{
		Challenges: chMgr,
		Keys:       keys,
		Apple:      appleVerifier,
		Metrics:    metrics,
	})
	if err != nil {
		t.Fatalf("verifier.New: %v", err)
	}

	route := &verdict.RoutePolicy{
		Match:            "POST /v1/transfer",
		Enforcement:      verdict.EnforcementEnforce,
		Mode:             verdict.ModeProof,
		AllowedProviders: []verdict.Provider{verdict.ProviderIOSAppAttest},
		MinTier:          verdict.TierVerified,
	}

	// Register an iOS key and a revoked iOS key.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkixBytes, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	const keyID = "ios-key-1"
	_ = keys.CreateKey(ctx, &store.DeviceKey{
		KeyID:         keyID,
		Provider:      verdict.ProviderIOSAppAttest,
		AppID:         appID,
		Environment:   verdict.EnvProduction,
		PublicKeyPKIX: pkixBytes,
		SecurityLevel: verdict.SecurityLevelSecureEnclave,
	})
	_ = keys.CreateKey(ctx, &store.DeviceKey{
		KeyID:         "ios-revoked",
		Provider:      verdict.ProviderIOSAppAttest,
		AppID:         appID,
		Environment:   verdict.EnvProduction,
		PublicKeyPKIX: pkixBytes,
		Revoked:       true,
	})

	makeAppleReq := func(kid string, signCount uint32, ch *challenge.IssuedChallenge) verifier.RequestInput {
		canon, _ := canonical.Build(canonical.RequestInput{
			Method: "POST", Host: "api.example.com", RawPathAndQuery: "/v1/transfer",
			ContentType: "application/json", RawBody: []byte(`{"amt":10}`),
			ChallengeID: ch.ChallengeID, Nonce: ch.Nonce,
			Provider: string(verdict.ProviderIOSAppAttest), KeyID: kid,
		})
		rpIDHash := sha256.Sum256([]byte(appID))
		authData := make([]byte, 37)
		copy(authData[:32], rpIDHash[:])
		binary.BigEndian.PutUint32(authData[33:37], signCount)
		nonceInput := append(append([]byte{}, authData...), canon.RequestHash[:]...)
		nonceDigest := sha256.Sum256(nonceInput)
		sig, _ := ecdsa.SignASN1(rand.Reader, priv, nonceDigest[:])
		cborBytes, _ := cbor.Marshal(map[string]any{
			"signature":         sig,
			"authenticatorData": authData,
		})
		return verifier.RequestInput{
			Method: "POST", Host: "api.example.com", RawRequestURI: "/v1/transfer",
			ContentType: "application/json", RawBody: []byte(`{"amt":10}`),
			Headers: http.Header{
				"X-Attest-Version":      {"1"},
				"X-Attest-Mode":         {"proof"},
				"X-Attest-Provider":     {"ios_app_attest"},
				"X-Attest-Key-Id":       {kid},
				"X-Attest-Challenge-Id": {ch.ChallengeID},
				"X-Attest-Nonce":        {ch.Nonce},
				"X-Attest-Proof":        {base64.RawURLEncoding.EncodeToString(cborBytes)},
			},
		}
	}

	// 1. Valid Apple Mode A assertion with signCount=1 succeeds.
	ch1, _ := eng.IssueChallenge(challenge.PurposeAssert, verdict.ProviderIOSAppAttest, keyID)
	res1 := eng.VerifyRequest(ctx, makeAppleReq(keyID, 1, ch1), route, true)
	if !res1.Allowed || res1.Verdict.Tier != verdict.TierVerified {
		t.Fatalf("expected valid Apple Mode A assertion, got %+v", res1)
	}

	// 2. Replayed signCount=1 with a fresh challenge -> 401 CHALLENGE_REPLAYED + counterReject metric.
	ch2, _ := eng.IssueChallenge(challenge.PurposeAssert, verdict.ProviderIOSAppAttest, keyID)
	resReplay := eng.VerifyRequest(ctx, makeAppleReq(keyID, 1, ch2), route, true)
	if resReplay.Allowed || resReplay.ErrorCode != verdict.ErrCodeChallengeReplayed || metrics.counterReject != 1 {
		t.Fatalf("expected counter replay reject, got res=%+v counterReject=%d", resReplay, metrics.counterReject)
	}

	// 3. Unknown Apple key -> 401 REATTEST_REQUIRED + reattest metric.
	chUnk, _ := eng.IssueChallenge(challenge.PurposeAssert, verdict.ProviderIOSAppAttest, "unknown-ios")
	resUnk := eng.VerifyRequest(ctx, makeAppleReq("unknown-ios", 1, chUnk), route, true)
	if resUnk.Allowed || resUnk.ErrorCode != verdict.ErrCodeReattestRequired || metrics.reattests != 1 {
		t.Fatalf("expected REATTEST_REQUIRED, got res=%+v reattests=%d", resUnk, metrics.reattests)
	}

	// 4. Revoked Apple key -> 403 INVALID_PROOF.
	chRev, _ := eng.IssueChallenge(challenge.PurposeAssert, verdict.ProviderIOSAppAttest, "ios-revoked")
	resRev := eng.VerifyRequest(ctx, makeAppleReq("ios-revoked", 1, chRev), route, true)
	if resRev.Allowed || resRev.Status != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked iOS key, got %+v", resRev)
	}

	// 5. Expired challenge -> 401 CHALLENGE_EXPIRED.
	shortChMgr, _ := challenge.NewManager([]byte("0123456789abcdef0123456789abcdef"), 15*time.Millisecond, spent)
	engShort, _ := verifier.New(verifier.Config{Challenges: shortChMgr, Keys: keys, Apple: appleVerifier})
	chExp, _ := engShort.IssueChallenge(challenge.PurposeAssert, verdict.ProviderIOSAppAttest, keyID)
	time.Sleep(30 * time.Millisecond)
	resExp := engShort.VerifyRequest(ctx, makeAppleReq(keyID, 2, chExp), route, true)
	if resExp.Allowed || resExp.ErrorCode != verdict.ErrCodeChallengeExpired {
		t.Fatalf("expected CHALLENGE_EXPIRED, got %+v", resExp)
	}
}


