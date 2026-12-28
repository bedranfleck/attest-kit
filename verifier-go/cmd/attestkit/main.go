package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"

	postgresstore "github.com/bedranfleck/attest-kit/verifier-go/adapters/postgres"
	redisstore "github.com/bedranfleck/attest-kit/verifier-go/adapters/redis"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/challenge"
	httpmw "github.com/bedranfleck/attest-kit/verifier-go/pkg/middleware/http"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/androidkey"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/apple"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/provider/mock"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/session"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verifier"
)

// Build-time version metadata injected via -ldflags.
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "serve":
		err = runServe(args)
	case "proxy":
		err = runProxy(args)
	case "doctor":
		err = runDoctor(args)
	case "inspect":
		err = runInspect(args)
	case "mock-sign":
		err = runMockSign(args)
	case "version", "--version", "-v":
		fmt.Printf("attestkit %s (commit %s, built %s, mock=%t)\n", version, commit, buildDate, mock.Enabled)
		return
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "attestkit %s failed: %v\n", sub, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `AttestKit — Self-hosted mobile device attestation verifier & sidecar

Usage:
  attestkit serve     [flags]   Run control-plane HTTP API, /v1/verify, /metrics, and Envoy ext_authz v3 gRPC
  attestkit proxy     [flags]   Run drop-in transparent HTTP reverse proxy in front of any backend
  attestkit doctor    [flags]   Validate policy YAML, ES256 keys, Redis/Postgres connectivity, and build tags
  attestkit inspect   [flags]   Decode Apple App Attest CBOR or Android Key Attestation X.509 cert into JSON
  attestkit version             Print version, commit, build date, and mock-tag status
  attestkit mock-sign [flags]   Sign (and optionally send) a Mode A request using the mock provider`)
}

type runtimeFlags struct {
	httpAddr              string
	envoyGRPCAddr         string
	policyPath            string
	hmacSecret            string
	sessionKeyPEM         string
	sessionKID            string
	issuer                string
	audience              string
	redisURL              string
	postgresURL           string
	appleAppIDs           string
	androidPackages       string
	androidSigningDigests string
	allowedBootKeys       string
	allowDevMode          bool
	enableMock            bool
}

func bindRuntimeFlags(fs *flag.FlagSet) *runtimeFlags {
	f := &runtimeFlags{}
	fs.StringVar(&f.httpAddr, "http", ":8080", "HTTP listen address")
	fs.StringVar(&f.envoyGRPCAddr, "envoy-grpc", "", "Optional Envoy ext_authz v3 gRPC listen address (e.g. :9090)")
	fs.StringVar(&f.policyPath, "policy", "", "Path to policy YAML file")
	fs.StringVar(&f.hmacSecret, "hmac-secret", os.Getenv("ATTESTKIT_HMAC_SECRET"), "HMAC-SHA256 secret for stateless challenges (32+ bytes)")
	fs.StringVar(&f.sessionKeyPEM, "session-key", os.Getenv("ATTESTKIT_SESSION_KEY_PEM"), "Path to ES256 private key PEM file for Mode B JWTs")
	fs.StringVar(&f.sessionKID, "session-kid", "k1", "Active ES256 signing key ID (kid)")
	fs.StringVar(&f.issuer, "issuer", "https://attestkit.local", "Mode B JWT iss claim")
	fs.StringVar(&f.audience, "audience", "https://api.local", "Mode B JWT aud claim")
	fs.StringVar(&f.redisURL, "redis-url", os.Getenv("ATTESTKIT_REDIS_URL"), "Optional Redis URL for SpentNonceStore")
	fs.StringVar(&f.postgresURL, "postgres-url", os.Getenv("ATTESTKIT_POSTGRES_URL"), "Optional PostgreSQL URL for durable DeviceKeyStore")
	fs.StringVar(&f.appleAppIDs, "apple-app-ids", os.Getenv("ATTESTKIT_APPLE_APP_IDS"), "Comma-separated iOS App IDs (<TEAM_ID>.<BUNDLE_ID>) for Apple App Attest")
	fs.StringVar(&f.androidPackages, "android-packages", os.Getenv("ATTESTKIT_ANDROID_PACKAGES"), "Comma-separated Android package names for Hardware Key Attestation")
	fs.StringVar(&f.androidSigningDigests, "android-signing-digests", os.Getenv("ATTESTKIT_ANDROID_SIGNING_DIGESTS"), "Comma-separated lowercase hex SHA-256 APK signing certificate digests")
	fs.StringVar(&f.allowedBootKeys, "allowed-boot-keys", os.Getenv("ATTESTKIT_ALLOWED_BOOT_KEYS"), "Comma-separated label=hex entries for trusted SelfSigned ROM verifiedBootKey hashes (e.g. grapheneos=<sha256>)")
	fs.BoolVar(&f.allowDevMode, "dev", false, "Allow ephemeral dev signing keys and sandbox/mock attestations")
	fs.BoolVar(&f.enableMock, "mock", false, "Enable mock provider (requires -tags attestkit_mock build)")
	return f
}

func buildRuntime(ctx context.Context, f *runtimeFlags, reg prometheus.Registerer) (*verifier.Engine, *verdict.Policy, func(), error) {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cleanups := []func(){}
	cleanupAll := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	var policy *verdict.Policy
	if f.policyPath != "" {
		raw, err := os.ReadFile(f.policyPath)
		if err != nil {
			return nil, nil, cleanupAll, fmt.Errorf("read policy %q: %w", f.policyPath, err)
		}
		policy, err = verdict.ParsePolicyYAML(raw)
		if err != nil {
			return nil, nil, cleanupAll, err
		}
	} else {
		policy = &verdict.Policy{Defaults: verdict.PolicyDefaults{UnmatchedRoute: verdict.UnmatchedFailClosed}}
		_ = policy.Compile()
	}

	// SpentNonceStore: Redis SETNX or Memory.
	var spent store.SpentNonceStore
	if f.redisURL != "" {
		opts, err := redis.ParseURL(f.redisURL)
		if err != nil {
			return nil, nil, cleanupAll, fmt.Errorf("parse redis-url: %w", err)
		}
		rdb := redis.NewClient(opts)
		if err := rdb.Ping(ctx).Err(); err != nil {
			return nil, nil, cleanupAll, fmt.Errorf("redis ping failed: %w", err)
		}
		cleanups = append(cleanups, func() { _ = rdb.Close() })
		spent, err = redisstore.NewSpentNonceStore(rdb, "attestkit:spent:")
		if err != nil {
			return nil, nil, cleanupAll, err
		}
	} else {
		spent = store.NewMemorySpentNonceStore()
	}

	// DeviceKeyStore: Postgres durable store or Memory.
	var keys store.DeviceKeyStore
	if f.postgresURL != "" {
		pool, err := pgxpool.New(ctx, f.postgresURL)
		if err != nil {
			cleanupAll()
			return nil, nil, cleanupAll, fmt.Errorf("connect postgres: %w", err)
		}
		if err := pool.Ping(ctx); err != nil {
			pool.Close()
			cleanupAll()
			return nil, nil, cleanupAll, fmt.Errorf("postgres ping failed: %w", err)
		}
		cleanups = append(cleanups, pool.Close)
		pgStore, err := postgresstore.NewDeviceKeyStore(pool)
		if err != nil {
			cleanupAll()
			return nil, nil, cleanupAll, err
		}
		if err := pgStore.Migrate(ctx); err != nil {
			cleanupAll()
			return nil, nil, cleanupAll, fmt.Errorf("postgres migrate: %w", err)
		}
		keys = pgStore
	} else {
		if !f.allowDevMode {
			logger.Warn("running with in-memory DeviceKeyStore; configure --postgres-url for production durability")
		}
		keys = store.NewMemoryDeviceKeyStore()
	}

	// Stateless HMAC challenge manager.
	secret := []byte(f.hmacSecret)
	if len(secret) == 0 {
		if !f.allowDevMode {
			cleanupAll()
			return nil, nil, cleanupAll, errors.New("--hmac-secret (or ATTESTKIT_HMAC_SECRET) is required outside --dev mode")
		}
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
		logger.Warn("generated ephemeral dev HMAC challenge secret")
	}
	chMgr, err := challenge.NewManager(secret, challenge.DefaultTTL, spent)
	if err != nil {
		cleanupAll()
		return nil, nil, cleanupAll, err
	}

	// ES256 Session Manager (forbids ephemeral keys outside --dev mode).
	var activeKey session.SigningKey
	if f.sessionKeyPEM != "" {
		pemBytes, err := os.ReadFile(f.sessionKeyPEM)
		if err != nil {
			cleanupAll()
			return nil, nil, cleanupAll, fmt.Errorf("read session key PEM: %w", err)
		}
		priv, err := session.ParseECPrivateKeyPEM(pemBytes)
		if err != nil {
			cleanupAll()
			return nil, nil, cleanupAll, err
		}
		activeKey = session.SigningKey{KID: f.sessionKID, PrivateKey: priv}
	} else {
		if !f.allowDevMode {
			cleanupAll()
			return nil, nil, cleanupAll, errors.New("--session-key PEM is required outside --dev mode (ephemeral keys break multi-replica JWKS)")
		}
		activeKey, err = session.GenerateDevKey(f.sessionKID)
		if err != nil {
			cleanupAll()
			return nil, nil, cleanupAll, err
		}
		logger.Warn("generated ephemeral dev ES256 session signing key", "kid", f.sessionKID)
	}

	sessMgr, err := session.NewManager(session.Config{
		Issuer:    f.issuer,
		Audience:  f.audience,
		TTL:       session.DefaultTTL,
		ActiveKey: activeKey,
	})
	if err != nil {
		cleanupAll()
		return nil, nil, cleanupAll, err
	}

	var appleProv *apple.Verifier
	if ids := splitCSV(f.appleAppIDs); len(ids) > 0 {
		appleProv, err = apple.NewVerifier(apple.Config{
			AllowedAppIDs: ids,
		})
		if err != nil {
			cleanupAll()
			return nil, nil, cleanupAll, fmt.Errorf("init apple verifier: %w", err)
		}
		logger.Info("apple app attest provider enabled", "app_ids", ids)
	}

	var androidKeyProv *androidkey.Verifier
	if pkgs := splitCSV(f.androidPackages); len(pkgs) > 0 {
		digests := splitCSV(f.androidSigningDigests)
		allowedPkgs := make([]androidkey.AllowedPackage, 0, len(pkgs))
		for _, pkg := range pkgs {
			allowedPkgs = append(allowedPkgs, androidkey.AllowedPackage{
				PackageName:        pkg,
				SigningCertDigests: digests,
			})
		}
		bootKeys := parseBootKeys(f.allowedBootKeys)
		androidKeyProv, err = androidkey.NewVerifier(androidkey.Config{
			AllowedPackages:         allowedPkgs,
			AllowedVerifiedBootKeys: bootKeys,
		})
		if err != nil {
			cleanupAll()
			return nil, nil, cleanupAll, fmt.Errorf("init androidkey verifier: %w", err)
		}
		logger.Info("android key attestation provider enabled", "packages", pkgs, "allowlisted_boot_keys", len(bootKeys))
	}

	var mockProv *mock.Verifier
	if f.enableMock {
		mockProv, err = mock.New()
		if err != nil {
			cleanupAll()
			return nil, nil, cleanupAll, err
		}
		logger.Warn("mock attestation provider ENABLED (never use in production)")
	}

	metrics := newPromMetrics(reg)
	eng, err := verifier.New(verifier.Config{
		Challenges:           chMgr,
		Sessions:             sessMgr,
		Keys:                 keys,
		Apple:                appleProv,
		AndroidKey:           androidKeyProv,
		Mock:                 mockProv,
		Logger:               logger,
		Metrics:              metrics,
		AllowSandboxAtAttest: f.allowDevMode || f.enableMock,
	})
	if err != nil {
		cleanupAll()
		return nil, nil, cleanupAll, err
	}
	return eng, policy, cleanupAll, nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	f := bindRuntimeFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	reg := prometheus.NewRegistry()
	eng, policy, cleanup, err := buildRuntime(ctx, f, reg)
	defer cleanup()
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.Handle("/", httpmw.ControlPlaneHandler(eng, policy))

	httpSrv := &http.Server{
		Addr:              f.httpAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		slog.Info("attestkit serve HTTP listening", "addr", f.httpAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var grpcSrv *grpc.Server
	if f.envoyGRPCAddr != "" {
		lis, err := net.Listen("tcp", f.envoyGRPCAddr)
		if err != nil {
			return fmt.Errorf("listen envoy-grpc %s: %w", f.envoyGRPCAddr, err)
		}
		grpcSrv = grpc.NewServer()
		authv3.RegisterAuthorizationServer(grpcSrv, &extAuthzServer{engine: eng, policy: policy})
		go func() {
			slog.Info("attestkit Envoy ext_authz v3 gRPC listening", "addr", f.envoyGRPCAddr)
			if err := grpcSrv.Serve(lis); err != nil {
				errCh <- err
			}
		}()
	}

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		if grpcSrv != nil {
			grpcSrv.GracefulStop()
		}
		return nil
	case err := <-errCh:
		return err
	}
}

func runProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	f := bindRuntimeFlags(fs)
	upstreamStr := fs.String("upstream", os.Getenv("ATTESTKIT_UPSTREAM"), "Upstream backend URL to proxy verified traffic to (e.g. http://localhost:3000)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *upstreamStr == "" {
		return errors.New("--upstream is required for attestkit proxy")
	}
	upstreamURL, err := url.Parse(*upstreamStr)
	if err != nil {
		return fmt.Errorf("parse --upstream: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	reg := prometheus.NewRegistry()
	eng, policy, cleanup, err := buildRuntime(ctx, f, reg)
	defer cleanup()
	if err != nil {
		return err
	}

	rp := httputil.NewSingleHostReverseProxy(upstreamURL)
	protectedProxy := httpmw.PolicyMiddleware(eng, policy, rp)
	controlPlane := httpmw.ControlPlaneHandler(eng, policy)
	metricsHandler := promhttp.HandlerFor(reg, promhttp.HandlerOpts{})

	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz", "/.well-known/jwks.json", "/v1/challenges", "/v1/attest", "/v1/sessions", "/v1/verify":
			controlPlane.ServeHTTP(w, r)
		case "/metrics":
			metricsHandler.ServeHTTP(w, r)
		default:
			protectedProxy.ServeHTTP(w, r)
		}
	})

	srv := &http.Server{
		Addr:              f.httpAddr,
		Handler:           root,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("attestkit proxy listening", "addr", f.httpAddr, "upstream", upstreamURL.String())
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	f := bindRuntimeFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	fmt.Printf("AttestKit Doctor\n")
	fmt.Printf("  mock_compiled: %v\n", mock.Enabled)

	if f.policyPath != "" {
		raw, err := os.ReadFile(f.policyPath)
		if err != nil {
			return fmt.Errorf("policy check failed: %w", err)
		}
		p, err := verdict.ParsePolicyYAML(raw)
		if err != nil {
			return fmt.Errorf("policy validation failed: %w", err)
		}
		fmt.Printf("  policy:        OK (%d routes, max_body_bytes=%d)\n", len(p.Routes), p.Defaults.MaxBodyBytes)
	} else {
		fmt.Printf("  policy:        SKIPPED (--policy not set)\n")
	}

	if f.sessionKeyPEM != "" {
		b, err := os.ReadFile(f.sessionKeyPEM)
		if err != nil {
			return fmt.Errorf("session-key read failed: %w", err)
		}
		if _, err := session.ParseECPrivateKeyPEM(b); err != nil {
			return fmt.Errorf("session-key parse failed: %w", err)
		}
		fmt.Printf("  session_key:   OK (ECDSA P-256)\n")
	} else {
		fmt.Printf("  session_key:   WARN (--session-key not set; required outside --dev)\n")
	}

	if f.redisURL != "" {
		opts, err := redis.ParseURL(f.redisURL)
		if err != nil {
			return err
		}
		rdb := redis.NewClient(opts)
		defer rdb.Close()
		if err := rdb.Ping(ctx).Err(); err != nil {
			return fmt.Errorf("redis ping failed: %w", err)
		}
		fmt.Printf("  redis:         OK\n")
	}

	if f.postgresURL != "" {
		pool, err := pgxpool.New(ctx, f.postgresURL)
		if err != nil {
			return err
		}
		defer pool.Close()
		if err := pool.Ping(ctx); err != nil {
			return fmt.Errorf("postgres ping failed: %w", err)
		}
		fmt.Printf("  postgres:      OK\n")
	}

	appleRoots, err := apple.EmbeddedRootInfo()
	if err != nil {
		return fmt.Errorf("embedded apple roots failed: %w", err)
	}
	fmt.Printf("  apple_roots:   OK (%d embedded)\n", len(appleRoots))
	for _, r := range appleRoots {
		fmt.Printf("    - %s (expires %s, sha256=%s...)\n", r.Name, r.NotAfter.Format("2006-01-02"), r.SHA256Fingerprint[:16])
	}

	googleRoots, err := androidkey.EmbeddedRootInfo()
	if err != nil {
		return fmt.Errorf("embedded google android roots failed: %w", err)
	}
	fmt.Printf("  android_roots: OK (%d embedded)\n", len(googleRoots))
	for _, r := range googleRoots {
		if r.SupportedByGoX509 {
			fmt.Printf("    - %s (expires %s, sha256=%s...)\n", r.Subject, r.NotAfter.Format("2006-01-02"), r.SHA256Fingerprint[:16])
		} else {
			fmt.Printf("    - %s (sha256=%s...)\n", r.Subject, r.SHA256Fingerprint[:16])
		}
	}

	fmt.Println("All checks passed.")
	return nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseBootKeys(raw string) map[string]string {
	out := make(map[string]string)
	for _, entry := range splitCSV(raw) {
		if k, v, ok := strings.Cut(entry, "="); ok {
			out[strings.ToLower(strings.TrimSpace(v))] = strings.TrimSpace(k)
		} else {
			out[strings.ToLower(entry)] = "custom_rom"
		}
	}
	return out
}

func runInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	kind := fs.String("type", "android-cert", "Artifact type: apple-cbor | android-cert")
	filePath := fs.String("file", "", "Path to raw or base64-encoded artifact (reads stdin if omitted)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var raw []byte
	var err error
	if *filePath != "" {
		raw, err = os.ReadFile(*filePath)
	} else {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 256*1024))
	}
	if err != nil {
		return err
	}

	// Attempt flexible base64 decoding if input looks ASCII.
	trimmed := strings.TrimSpace(string(raw))
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) > 0 {
		raw = decoded
	} else if decoded, err := base64.RawURLEncoding.DecodeString(trimmed); err == nil && len(decoded) > 0 {
		raw = decoded
	}

	var result map[string]any
	switch *kind {
	case "apple-cbor":
		result, err = apple.InspectAttestation(raw)
	case "android-cert":
		result, err = androidkey.InspectCertChain(raw)
	default:
		return fmt.Errorf("unknown --type %q (expected apple-cbor or android-cert)", *kind)
	}
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

func runMockSign(args []string) error {
	fs := flag.NewFlagSet("mock-sign", flag.ContinueOnError)
	baseURL := fs.String("base-url", "http://localhost:8080", "AttestKit proxy/server base URL")
	method := fs.String("method", "POST", "HTTP method")
	reqPath := fs.String("path", "/v1/transfers/tx-42?currency=BRL", "Raw request path and query")
	bodyStr := fs.String("body", `{"amount":1500}`, "Raw request body")
	contentType := fs.String("content-type", "application/json", "Content-Type header")
	appID := fs.String("app-id", "com.example.quickstart", "App ID for mock attestation")
	send := fs.Bool("send", false, "Send the signed request live to --base-url and print the response")
	if err := fs.Parse(args); err != nil {
		return err
	}

	base := strings.TrimRight(*baseURL, "/")
	parsedBase, err := url.Parse(base)
	if err != nil {
		return err
	}

	// 1. Issue attest challenge.
	chResp, err := http.Post(base+"/v1/challenges", "application/json", bytes.NewBufferString(`{"purpose":"attest","provider":"mock"}`))
	if err != nil {
		return fmt.Errorf("request attest challenge: %w", err)
	}
	defer chResp.Body.Close()
	if chResp.StatusCode != 200 {
		b, _ := io.ReadAll(chResp.Body)
		return fmt.Errorf("attest challenge HTTP %d: %s", chResp.StatusCode, string(b))
	}
	var attCh challenge.IssuedChallenge
	if err := json.NewDecoder(chResp.Body).Decode(&attCh); err != nil {
		return err
	}

	// 2. Generate ephemeral P-256 mock key & attest.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	pubPKIX, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubPKIX})

	attReqBody, _ := json.Marshal(map[string]any{
		"provider":      "mock",
		"challenge_id":  attCh.ChallengeID,
		"nonce":         attCh.Nonce,
		"app_id":        *appID,
		"issue_session": true,
		"evidence": map[string]any{
			"public_key_pem": string(pubPEM),
		},
	})
	attResp, err := http.Post(base+"/v1/attest", "application/json", bytes.NewReader(attReqBody))
	if err != nil {
		return fmt.Errorf("POST /v1/attest: %w", err)
	}
	defer attResp.Body.Close()
	if attResp.StatusCode != 200 {
		b, _ := io.ReadAll(attResp.Body)
		return fmt.Errorf("attest HTTP %d: %s", attResp.StatusCode, string(b))
	}
	var attOut verifier.AttestResponse
	if err := json.NewDecoder(attResp.Body).Decode(&attOut); err != nil {
		return err
	}

	// 3. Request assert challenge and sign Mode A request.
	assertChReq, _ := json.Marshal(map[string]any{
		"purpose":  "assert",
		"provider": "mock",
		"key_id":   attOut.KeyID,
	})
	assertChResp, err := http.Post(base+"/v1/challenges", "application/json", bytes.NewReader(assertChReq))
	if err != nil {
		return err
	}
	defer assertChResp.Body.Close()
	var assertCh challenge.IssuedChallenge
	if err := json.NewDecoder(assertChResp.Body).Decode(&assertCh); err != nil {
		return err
	}

	ts := fmt.Sprintf("%d", time.Now().Unix())
	canonOut, err := canonical.Build(canonical.RequestInput{
		Method:          *method,
		Host:            parsedBase.Host,
		RawPathAndQuery: *reqPath,
		ContentType:     *contentType,
		RawBody:         []byte(*bodyStr),
		ChallengeID:     assertCh.ChallengeID,
		Nonce:           assertCh.Nonce,
		Timestamp:       ts,
		Provider:        "mock",
		KeyID:           attOut.KeyID,
	})
	if err != nil {
		return err
	}
	sigDER, err := ecdsa.SignASN1(rand.Reader, priv, canonOut.RequestHash[:])
	if err != nil {
		return err
	}
	proof := base64.RawURLEncoding.EncodeToString(sigDER)

	headers := map[string]string{
		"Content-Type":          *contentType,
		"X-Attest-Version":      "1",
		"X-Attest-Mode":         "proof",
		"X-Attest-Provider":     "mock",
		"X-Attest-Key-Id":       attOut.KeyID,
		"X-Attest-Challenge-Id": assertCh.ChallengeID,
		"X-Attest-Nonce":        assertCh.Nonce,
		"X-Attest-Timestamp":    ts,
		"X-Attest-Proof":        proof,
	}

	if !*send {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"key_id":        attOut.KeyID,
			"session_token": attOut.SessionToken,
			"headers":       headers,
		})
	}

	req, err := http.NewRequest(strings.ToUpper(*method), base+*reqPath, bytes.NewBufferString(*bodyStr))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	fmt.Printf("HTTP %d\n%s\n", resp.StatusCode, string(respBody))
	return nil
}
