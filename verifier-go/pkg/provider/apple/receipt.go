package apple

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

// Apple App Attest Receipt ASN.1 attribute types (RFC-defined in Apple documentation).
const (
	receiptAttrAppID       = 2
	receiptAttrPublicKey   = 3 // Certificate or public key bound to receipt
	receiptAttrRiskMetric  = 4 // Approximate 30-day attested-key count
	receiptAttrEnvironment = 17
	receiptAttrCreation    = 19
	receiptAttrExpiration  = 21
)

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
)

// ParsedReceipt holds the cryptographically verified attributes extracted from an Apple receipt.
type ParsedReceipt struct {
	AppID       string
	Environment verdict.Environment
	RiskMetric  int
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// RFC 5652 CMS SignedData ASN.1 structures.
type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo cmsEncapContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []cmsSignerInfo `asn1:"set"`
}

type cmsEncapContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type cmsSignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    cmsAlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm cmsAlgorithmIdentifier
	Signature          []byte
}

type cmsAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type appleReceiptAttribute struct {
	Type    int
	Version int
	Value   []byte
}

// VerifyReceiptCMS verifies an Apple App Attest PKCS#7/CMS SignedData receipt against
// ReceiptRootPool and enforces binding to expectedAppID, expectedPub, and expectedEnv.
// This blocks jailbroken farms from swapping clean-device receipts into attStmt.receipt.
func (v *Verifier) VerifyReceiptCMS(
	rawCMS []byte,
	expectedAppID string,
	expectedPub *ecdsa.PublicKey,
	expectedEnv verdict.Environment,
) (*ParsedReceipt, error) {
	if len(rawCMS) == 0 || len(rawCMS) > MaxCBORBytes {
		return nil, errors.New("invalid receipt CMS size")
	}

	var ci cmsContentInfo
	rest, err := asn1.Unmarshal(rawCMS, &ci)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("unmarshal CMS ContentInfo: %w", err)
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("unexpected CMS contentType %v", ci.ContentType)
	}

	var sd cmsSignedData
	if rest, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("unmarshal CMS SignedData: %w", err)
	}
	if len(sd.SignerInfos) == 0 {
		return nil, errors.New("CMS SignedData has no signerInfos")
	}

	// Extract encapsulated content bytes.
	var encapContent []byte
	if _, err := asn1.Unmarshal(sd.EncapContentInfo.Content.Bytes, &encapContent); err != nil {
		return nil, fmt.Errorf("unmarshal receipt encapsulated content: %w", err)
	}

	// Parse embedded certificates from [0] IMPLICIT CertificateSet.
	certs, err := parseCMSCertificates(sd.Certificates.Bytes)
	if err != nil || len(certs) == 0 {
		return nil, fmt.Errorf("parse CMS certificates: %v", err)
	}

	now := v.cfg.Now().UTC()
	// Find a signer certificate that chains to ReceiptRootPool and verifies the CMS signature.
	verifiedSigner := false
	intermediates := x509.NewCertPool()
	for _, c := range certs {
		intermediates.AddCert(c)
	}

	for _, si := range sd.SignerInfos {
		for _, cert := range certs {
			if err := verifyCMSSignerSignature(cert, si, encapContent); err != nil {
				continue
			}
			if _, err := cert.Verify(x509.VerifyOptions{
				Roots:         v.cfg.ReceiptRootPool,
				Intermediates: intermediates,
				CurrentTime:   now,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			}); err != nil {
				continue
			}
			verifiedSigner = true
			break
		}
		if verifiedSigner {
			break
		}
	}
	if !verifiedSigner {
		return nil, errors.New("CMS receipt signature or certificate chain verification failed")
	}

	// Parse Apple receipt payload: SET OF SEQUENCE { type INTEGER, version INTEGER, value OCTET STRING }.
	parsed, err := parseAppleReceiptPayload(encapContent, expectedAppID, expectedPub, expectedEnv, now)
	if err != nil {
		return nil, err
	}
	return parsed, nil
}

func parseCMSCertificates(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	cur := raw
	for len(cur) > 0 {
		var elem asn1.RawValue
		var err error
		cur, err = asn1.Unmarshal(cur, &elem)
		if err != nil {
			return nil, err
		}
		cert, err := x509.ParseCertificate(elem.FullBytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func verifyCMSSignerSignature(cert *x509.Certificate, si cmsSignerInfo, content []byte) error {
	if !si.DigestAlgorithm.Algorithm.Equal(oidSHA256) {
		return errors.New("unsupported CMS digest algorithm (SHA-256 required)")
	}
	contentHash := sha256.Sum256(content)

	var signedDigest [32]byte
	if len(si.SignedAttrs.Bytes) > 0 {
		// Verify messageDigest attribute matches SHA256(content).
		foundDigest := false
		cur := si.SignedAttrs.Bytes
		for len(cur) > 0 {
			var attr cmsAttribute
			var err error
			cur, err = asn1.Unmarshal(cur, &attr)
			if err != nil {
				return err
			}
			if attr.Type.Equal(oidMessageDigest) {
				var md []byte
				if _, err := asn1.Unmarshal(attr.Values.Bytes, &md); err != nil {
					return err
				}
				if subtle.ConstantTimeCompare(md, contentHash[:]) != 1 {
					return errors.New("CMS messageDigest mismatch")
				}
				foundDigest = true
			}
		}
		if !foundDigest {
			return errors.New("CMS signedAttrs missing messageDigest")
		}
		// RFC 5652 Section 5.4: re-tag [0] IMPLICIT as universal SET (0x31) before hashing.
		setDER, err := asn1.Marshal(asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSet,
			IsCompound: true,
			Bytes:      si.SignedAttrs.Bytes,
		})
		if err != nil {
			return err
		}
		signedDigest = sha256.Sum256(setDER)
	} else {
		signedDigest = contentHash
	}

	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, signedDigest[:], si.Signature) {
			return errors.New("ECDSA CMS signature invalid")
		}
		return nil
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, signedDigest[:], si.Signature); err != nil {
			return fmt.Errorf("RSA CMS signature invalid: %w", err)
		}
		return nil
	default:
		return errors.New("unsupported CMS signer public key type")
	}
}

func parseAppleReceiptPayload(
	payload []byte,
	expectedAppID string,
	expectedPub *ecdsa.PublicKey,
	expectedEnv verdict.Environment,
	now time.Time,
) (*ParsedReceipt, error) {
	var setRaw asn1.RawValue
	rest, err := asn1.Unmarshal(payload, &setRaw)
	if err != nil || len(rest) != 0 || setRaw.Tag != asn1.TagSet {
		return nil, errors.New("receipt payload must be an ASN.1 SET")
	}

	var (
		gotAppID    string
		gotPubMatch bool
		gotEnv      verdict.Environment
		riskMetric  int
		createdAt   time.Time
		expiresAt   time.Time
	)

	expectedPKIX, err := x509.MarshalPKIXPublicKey(expectedPub)
	if err != nil {
		return nil, err
	}

	cur := setRaw.Bytes
	for len(cur) > 0 {
		var attr appleReceiptAttribute
		cur, err = asn1.Unmarshal(cur, &attr)
		if err != nil {
			return nil, fmt.Errorf("parse receipt attribute: %w", err)
		}
		switch attr.Type {
		case receiptAttrAppID:
			gotAppID = string(attr.Value)
		case receiptAttrPublicKey:
			// Field 3 may be a DER-encoded X.509 cert containing the attested public key
			// or raw SubjectPublicKeyInfo bytes.
			if cert, certErr := x509.ParseCertificate(attr.Value); certErr == nil {
				if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && pub.Equal(expectedPub) {
					gotPubMatch = true
				}
			} else if subtle.ConstantTimeCompare(attr.Value, expectedPKIX) == 1 {
				gotPubMatch = true
			}
		case receiptAttrRiskMetric:
			var metricVal int
			if _, err := asn1.Unmarshal(attr.Value, &metricVal); err == nil {
				riskMetric = metricVal
			} else if len(attr.Value) > 0 && len(attr.Value) <= 8 {
				riskMetric = int(new(big.Int).SetBytes(attr.Value).Int64())
			}
		case receiptAttrEnvironment:
			switch string(attr.Value) {
			case "Production":
				gotEnv = verdict.EnvProduction
			case "Sandbox":
				gotEnv = verdict.EnvSandbox
			default:
				return nil, fmt.Errorf("unknown receipt environment %q", string(attr.Value))
			}
		case receiptAttrCreation:
			if t, err := time.Parse(time.RFC3339, string(attr.Value)); err == nil {
				createdAt = t
			}
		case receiptAttrExpiration:
			if t, err := time.Parse(time.RFC3339, string(attr.Value)); err == nil {
				expiresAt = t
			}
		}
	}

	if subtle.ConstantTimeCompare([]byte(gotAppID), []byte(expectedAppID)) != 1 {
		return nil, fmt.Errorf("receipt app_id mismatch: got %q want %q", gotAppID, expectedAppID)
	}
	if !gotPubMatch {
		return nil, errors.New("receipt public key (field 3) does not match attested leaf public key")
	}
	if gotEnv != expectedEnv {
		return nil, fmt.Errorf("receipt environment mismatch: got %q want %q", gotEnv, expectedEnv)
	}
	if !createdAt.IsZero() && createdAt.After(now.Add(5*time.Minute)) {
		return nil, errors.New("receipt creation timestamp is in the future")
	}
	if !expiresAt.IsZero() && !expiresAt.After(now) {
		return nil, errors.New("receipt is expired")
	}

	return &ParsedReceipt{
		AppID:       gotAppID,
		Environment: gotEnv,
		RiskMetric:  riskMetric,
		CreatedAt:   createdAt,
		ExpiresAt:   expiresAt,
	}, nil
}

// ReceiptClient submits an Apple App Attest receipt to Apple's Data Server to obtain
// a refreshed CMS receipt carrying the latest 30-day key-churn risk metric.
type ReceiptClient interface {
	Refresh(ctx context.Context, env verdict.Environment, receiptCMS []byte) (refreshedCMS []byte, notModified bool, err error)
}

// AppleDataServerClient implements ReceiptClient against Apple's official endpoints.
type AppleDataServerClient struct {
	HTTPClient *http.Client
	AuthToken  func() (string, error) // Generates short-lived ES256 DeviceCheck JWT
}

// Refresh posts a base64-encoded receipt to Apple's App Attest Data Server.
func (c *AppleDataServerClient) Refresh(ctx context.Context, env verdict.Environment, receiptCMS []byte) ([]byte, bool, error) {
	endpoint := "https://data.appattest.apple.com/v1/attestationData"
	if env == verdict.EnvSandbox {
		endpoint = "https://data-development.appattest.apple.com/v1/attestationData"
	}
	bearer, err := c.AuthToken()
	if err != nil {
		return nil, false, fmt.Errorf("generate apple auth token: %w", err)
	}

	body := base64.StdEncoding.EncodeToString(receiptCMS)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewBufferString(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "text/plain")

	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("apple receipt server returned HTTP %d", resp.StatusCode)
	}
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, MaxCBORBytes))
	if err != nil {
		return nil, false, err
	}
	decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(rawResp)))
	if err != nil {
		return nil, false, fmt.Errorf("decode apple refreshed receipt: %w", err)
	}
	return decoded, false, nil
}

// ReceiptWorker supports both imperative RefreshReceipt(ctx, keyID) and an optional
// background polling loop using distributed leases from DeviceKeyStore.
type ReceiptWorker struct {
	verifier        *Verifier
	keys            store.DeviceKeyStore
	client          ReceiptClient
	logger          *slog.Logger
	refreshInterval time.Duration
	pollInterval    time.Duration
	leaseDuration   time.Duration
	batchSize       int
}

// ReceiptWorkerConfig configures the optional Apple receipt refresh worker.
type ReceiptWorkerConfig struct {
	Verifier        *Verifier
	Keys            store.DeviceKeyStore
	Client          ReceiptClient
	Logger          *slog.Logger
	RefreshInterval time.Duration // Default 24h
	PollInterval    time.Duration // Default 5m
	LeaseDuration   time.Duration // Default 10m
	BatchSize       int           // Default 25
}

// NewReceiptWorker creates a receipt refresh worker.
func NewReceiptWorker(cfg ReceiptWorkerConfig) (*ReceiptWorker, error) {
	if cfg.Verifier == nil || cfg.Keys == nil || cfg.Client == nil {
		return nil, errors.New("verifier, keys store, and receipt client are required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 24 * time.Hour
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Minute
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = 10 * time.Minute
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 25
	}
	return &ReceiptWorker{
		verifier:        cfg.Verifier,
		keys:            cfg.Keys,
		client:          cfg.Client,
		logger:          cfg.Logger,
		refreshInterval: cfg.RefreshInterval,
		pollInterval:    cfg.PollInterval,
		leaseDuration:   cfg.LeaseDuration,
		batchSize:       cfg.BatchSize,
	}, nil
}

// RefreshReceipt imperatively refreshes, cryptographically re-verifies, and persists
// a single iOS key's App Attest receipt and risk metric.
func (w *ReceiptWorker) RefreshReceipt(ctx context.Context, keyID string) (*ParsedReceipt, error) {
	devKey, err := w.keys.GetKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	return w.refreshKey(ctx, devKey)
}

func (w *ReceiptWorker) refreshKey(ctx context.Context, devKey *store.DeviceKey) (*ParsedReceipt, error) {
	if len(devKey.ReceiptCMS) == 0 {
		return nil, errors.New("key has no stored receipt")
	}
	pubAny, err := x509.ParsePKIXPublicKey(devKey.PublicKeyPKIX)
	if err != nil {
		return nil, err
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("stored key is not ECDSA")
	}

	refreshedCMS, notModified, err := w.client.Refresh(ctx, devKey.Environment, devKey.ReceiptCMS)
	if err != nil {
		return nil, err
	}
	now := w.verifier.cfg.Now().UTC()
	nextRefresh := now.Add(w.refreshInterval)
	if notModified {
		if err := w.keys.UpdateReceipt(ctx, devKey.KeyID, devKey.ReceiptCMS, devKey.RiskMetric, nextRefresh); err != nil {
			return nil, err
		}
		return &ParsedReceipt{
			AppID:       devKey.AppID,
			Environment: devKey.Environment,
			RiskMetric:  devKey.RiskMetric,
		}, nil
	}

	// Re-verify CMS signature & binding on the refreshed receipt before updating stored risk metric.
	parsed, err := w.verifier.VerifyReceiptCMS(refreshedCMS, devKey.AppID, pub, devKey.Environment)
	if err != nil {
		return nil, fmt.Errorf("verify refreshed receipt: %w", err)
	}
	if err := w.keys.UpdateReceipt(ctx, devKey.KeyID, refreshedCMS, parsed.RiskMetric, nextRefresh); err != nil {
		return nil, err
	}
	return parsed, nil
}

// RunOnce claims a batch of leased keys due for refresh and processes them.
func (w *ReceiptWorker) RunOnce(ctx context.Context) int {
	now := w.verifier.cfg.Now().UTC()
	keys, err := w.keys.ClaimReceiptsDueForRefresh(ctx, now, w.leaseDuration, w.batchSize)
	if err != nil {
		w.logger.Error("claim receipts due for refresh failed", "error", err)
		return 0
	}
	refreshed := 0
	for _, k := range keys {
		if _, err := w.refreshKey(ctx, k); err != nil {
			w.logger.Warn("apple receipt refresh failed", "key_id", k.KeyID, "error", err)
			continue
		}
		refreshed++
	}
	return refreshed
}

// Run starts the optional background polling loop until ctx is canceled.
func (w *ReceiptWorker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.RunOnce(ctx)
		}
	}
}
