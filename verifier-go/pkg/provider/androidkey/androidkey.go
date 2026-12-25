// Package androidkey implements direct Android Hardware Key Attestation
// (Keymaster / KeyMint X.509 OID 1.3.6.1.4.1.11129.2.1.17) verification without
// requiring Google Play Services. Supports GrapheneOS verifiedBootKey allowlists,
// retroactive keybox revocation checks, and strict hardware origin enforcement.
package androidkey

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

var (
	// OIDAndroidKeyAttestation is AOSP's KeyDescription X.509 extension OID.
	OIDAndroidKeyAttestation = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

	ErrInvalidAttestation = errors.New("invalid android key attestation")
	ErrInvalidAssertion   = errors.New("invalid android key assertion")
	ErrRevokedKeybox      = errors.New("android attestation certificate chain revoked")
)

// AOSP Keymaster / KeyMint constants.
const (
	SecurityLevelSoftware           = 0
	SecurityLevelTrustedEnvironment = 1
	SecurityLevelStrongBox          = 2

	VerifiedBootVerified   = 0
	VerifiedBootSelfSigned = 1
	VerifiedBootUnverified = 2
	VerifiedBootFailed     = 3

	KMOriginGenerated        = 0
	KMAlgorithmEC            = 3
	KMECCurveP256            = 1
	KMPurposeSign            = 2
	KMDigestSHA256           = 4
)

// AllowedPackage configures an accepted Android package name, minimum versionCode,
// and allowed APK signing certificate SHA-256 digests (lowercase hex).
type AllowedPackage struct {
	PackageName        string
	MinVersionCode     int64
	SigningCertDigests []string // lowercase hex SHA-256 of APK signing cert(s)
}

// Config configures the Android Hardware Key Attestation verifier.
type Config struct {
	// RootPool contains the trusted Google Hardware Attestation + RKP root CAs
	// (legacy RSA-4096, EC P-384, RKP roots, Feb 2026 Key Attestation CA1, etc.).
	RootPool *x509.CertPool
	// Revocation checks non-root cert serials against Google's status list.
	Revocation RevocationChecker
	// AllowedPackages defines accepted Android apps and their signing certs.
	AllowedPackages []AllowedPackage
	// AllowedVerifiedBootKeys maps lowercase hex SHA-256 of verifiedBootKey (or raw
	// verifiedBootKey hex) to a label (e.g. "grapheneos") for trusted SelfSigned ROMs.
	AllowedVerifiedBootKeys map[string]string
	// AllowlistedCustomROMTier sets the tier for allowlisted SelfSigned ROMs (default VERIFIED).
	AllowlistedCustomROMTier verdict.Tier
	// MaxPatchAgeMonths flags osPatchLevel older than this as OUTDATED_SECURITY_PATCH (default 12).
	MaxPatchAgeMonths int
	// Now overrides clock for deterministic tests.
	Now func() time.Time
}

// Verifier verifies Android Hardware Key Attestation chains and Mode A DER ECDSA proofs.
type Verifier struct {
	cfg      Config
	packages map[string]AllowedPackage
}

// AttestEvidence is the JSON evidence payload sent to POST /v1/attest for android_key_attestation.
type AttestEvidence struct {
	KeyID     string   `json:"key_id"`
	CertChain []string `json:"cert_chain"` // standard or raw base64 DER certificates, leaf first
}

// AttestResult holds the verified key record and TrustVerdict.
type AttestResult struct {
	Key     *store.DeviceKey
	Verdict *verdict.TrustVerdict
}

// NewVerifier creates a hardened Android Key Attestation verifier.
func NewVerifier(cfg Config) (*Verifier, error) {
	if cfg.RootPool == nil {
		pool, err := DefaultGoogleRootPool()
		if err != nil {
			return nil, fmt.Errorf("load default google android root pool: %w", err)
		}
		cfg.RootPool = pool
	}
	if len(cfg.AllowedPackages) == 0 {
		return nil, errors.New("androidkey verifier requires at least one AllowedPackage")
	}
	if cfg.Revocation == nil {
		cfg.Revocation = NewSWRRevocationCache(DefaultRevocationStatusURL, DefaultMaxStaleTTL, nil)
	}
	if cfg.AllowlistedCustomROMTier == "" {
		cfg.AllowlistedCustomROMTier = verdict.TierVerified
	}
	if cfg.MaxPatchAgeMonths <= 0 {
		cfg.MaxPatchAgeMonths = 12
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	pkgs := make(map[string]AllowedPackage, len(cfg.AllowedPackages))
	for _, p := range cfg.AllowedPackages {
		normDigests := make([]string, 0, len(p.SigningCertDigests))
		for _, d := range p.SigningCertDigests {
			normDigests = append(normDigests, strings.ToLower(strings.TrimSpace(d)))
		}
		p.SigningCertDigests = normDigests
		pkgs[p.PackageName] = p
	}
	return &Verifier{cfg: cfg, packages: pkgs}, nil
}

// KeyDescription represents AOSP OID 1.3.6.1.4.1.11129.2.1.17.
type KeyDescription struct {
	AttestationVersion       int
	AttestationSecurityLevel asn1.Enumerated
	KeymasterVersion         int
	KeymasterSecurityLevel   asn1.Enumerated
	AttestationChallenge     []byte
	UniqueID                 []byte
	SoftwareEnforced         asn1.RawValue
	TEEEnforced              asn1.RawValue
}

// ParsedAuthList holds the extracted tags from a Keymaster/KeyMint AuthorizationList.
type ParsedAuthList struct {
	Purposes         []int
	Algorithm        *int
	ECCurve          *int
	Digests          []int
	Origin           *int
	RootOfTrust      *RootOfTrust
	OSVersion        *int
	OSPatchLevel     *int
	BootPatchLevel   *int
	VendorPatchLevel *int
	AppIDBytes       []byte
}

// RootOfTrust represents AOSP RootOfTrust (3-field KM 2/3 or 4-field KM 4+/KeyMint).
type RootOfTrust struct {
	VerifiedBootKey   []byte
	DeviceLocked      bool
	VerifiedBootState asn1.Enumerated
	VerifiedBootHash  []byte // Optional (Keymaster 4+ / KeyMint)
}

// AttestationApplicationID represents AOSP tag 709 inside softwareEnforced.
type AttestationApplicationID struct {
	PackageInfos      []AttestationPackageInfo `asn1:"set"`
	SignatureDigests  [][]byte                 `asn1:"set"`
}

// AttestationPackageInfo identifies an owning Android package and its versionCode.
type AttestationPackageInfo struct {
	PackageName []byte
	Version     int64
}

// VerifyAttestation validates an Android Key Attestation X.509 certificate chain and
// hardware-enforced key claims without calling Google Play Services.
func (v *Verifier) VerifyAttestation(ctx context.Context, appID string, attestClientDataHash [32]byte, rawEvidence json.RawMessage) (*AttestResult, error) {
	pkgCfg, ok := v.packages[appID]
	if !ok {
		return nil, fmt.Errorf("%w: package %q not in allowlist", ErrInvalidAttestation, appID)
	}

	var ev AttestEvidence
	if err := json.Unmarshal(rawEvidence, &ev); err != nil {
		return nil, fmt.Errorf("%w: unmarshal evidence: %v", ErrInvalidAttestation, err)
	}
	if ev.KeyID == "" || len(ev.CertChain) < 2 {
		return nil, fmt.Errorf("%w: key_id and cert_chain (len>=2) required", ErrInvalidAttestation)
	}

	keyIDBytes, err := base64.RawURLEncoding.DecodeString(ev.KeyID)
	if err != nil || len(keyIDBytes) != 32 {
		return nil, fmt.Errorf("%w: key_id must be 32-byte base64url", ErrInvalidAttestation)
	}

	certs := make([]*x509.Certificate, 0, len(ev.CertChain))
	for i, b64Cert := range ev.CertChain {
		der, err := decodeBase64Flexible(b64Cert)
		if err != nil {
			return nil, fmt.Errorf("%w: decode cert[%d]: %v", ErrInvalidAttestation, i, err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: parse cert[%d]: %v", ErrInvalidAttestation, i, err)
		}
		certs = append(certs, c)
	}

	leaf := certs[0]
	// Strict leaf rules: leaf MUST NOT be a CA or hold CertSign key usage.
	if leaf.IsCA || (leaf.KeyUsage&x509.KeyUsageCertSign) != 0 {
		return nil, fmt.Errorf("%w: leaf certificate must not be a CA", ErrInvalidAttestation)
	}

	// Strict extension placement: ONLY chain[0] may carry OID 1.3.6.1.4.1.11129.2.1.17;
	// intermediates/roots MUST NOT carry it (prevents forged chain extension injection).
	leafExt := findAttestationExtension(leaf)
	if leafExt == nil {
		return nil, fmt.Errorf("%w: leaf missing OID 1.3.6.1.4.1.11129.2.1.17", ErrInvalidAttestation)
	}
	for i := 1; i < len(certs); i++ {
		if findAttestationExtension(certs[i]) != nil {
			return nil, fmt.Errorf("%w: non-leaf cert[%d] unexpectedly carries attestation extension", ErrInvalidAttestation, i)
		}
	}

	// Verify signature chain from leaf -> intermediates -> pinned Google/RKP RootPool.
	// Handle OEM leaf epoch quirks (NotBefore=1970 / NotAfter=2048) explicitly while
	// strictly validating intermediate & RKP validity against now.
	now := v.cfg.Now().UTC()
	if err := verifyAndroidCertChain(certs, v.cfg.RootPool, now); err != nil {
		return nil, fmt.Errorf("%w: cert chain verification: %v", ErrInvalidAttestation, err)
	}

	// Collect all non-root certificate serials (lowercase hex without leading zeros) and check revocation.
	certSerials := extractNonRootSerials(certs)
	if revoked, ser, reason, err := v.cfg.Revocation.IsRevoked(ctx, certSerials); err != nil {
		return nil, fmt.Errorf("revocation check failed: %w", err)
	} else if revoked {
		return nil, fmt.Errorf("%w: serial %s (%s)", ErrRevokedKeybox, ser, reason)
	}

	// Verify leaf public key is ECDSA P-256 and SHA256(SPKI) matches key_id.
	leafPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || leafPub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: leaf public key must be ECDSA P-256", ErrInvalidAttestation)
	}
	spkiHash := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(spkiHash[:], keyIDBytes) != 1 {
		return nil, fmt.Errorf("%w: key_id does not match leaf SPKI hash", ErrInvalidAttestation)
	}

	// Parse ASN.1 KeyDescription extension.
	kd, swAuth, teeAuth, err := ParseKeyDescription(leafExt)
	if err != nil {
		return nil, fmt.Errorf("%w: parse KeyDescription: %v", ErrInvalidAttestation, err)
	}

	// 1. Challenge binding.
	if subtle.ConstantTimeCompare(kd.AttestationChallenge, attestClientDataHash[:]) != 1 {
		return nil, fmt.Errorf("%w: attestationChallenge mismatch", ErrInvalidAttestation)
	}

	// 2. Require hardware-backed attestation & keymaster security levels (TEE or StrongBox).
	if kd.AttestationSecurityLevel == SecurityLevelSoftware || kd.KeymasterSecurityLevel == SecurityLevelSoftware {
		return nil, fmt.Errorf("%w: software-backed attestation rejected", ErrInvalidAttestation)
	}
	secLevel := verdict.SecurityLevelTEE
	if kd.AttestationSecurityLevel == SecurityLevelStrongBox && kd.KeymasterSecurityLevel == SecurityLevelStrongBox {
		secLevel = verdict.SecurityLevelStrongBox
	}

	// 3. Enforce hardware key origin == GENERATED (0) and EC P-256 SIGN+SHA256 in teeEnforced.
	// Blocks attackers from importing off-device private keys into KeyStore and getting them attested.
	if teeAuth.Origin == nil || *teeAuth.Origin != KMOriginGenerated {
		return nil, fmt.Errorf("%w: teeEnforced.origin must be GENERATED (0)", ErrInvalidAttestation)
	}
	if teeAuth.Algorithm == nil || *teeAuth.Algorithm != KMAlgorithmEC {
		return nil, fmt.Errorf("%w: teeEnforced.algorithm must be EC (3)", ErrInvalidAttestation)
	}
	if teeAuth.ECCurve != nil && *teeAuth.ECCurve != KMECCurveP256 {
		return nil, fmt.Errorf("%w: teeEnforced.ecCurve must be P-256 (1)", ErrInvalidAttestation)
	}
	if !slices.Contains(teeAuth.Purposes, KMPurposeSign) {
		return nil, fmt.Errorf("%w: teeEnforced.purpose must include SIGN (2)", ErrInvalidAttestation)
	}
	if len(teeAuth.Digests) > 0 && !slices.Contains(teeAuth.Digests, KMDigestSHA256) {
		return nil, fmt.Errorf("%w: teeEnforced.digest must include SHA_2_256 (4)", ErrInvalidAttestation)
	}

	// 4. Evaluate RootOfTrust strictly from teeEnforced.
	if teeAuth.RootOfTrust == nil {
		return nil, fmt.Errorf("%w: missing teeEnforced.rootOfTrust", ErrInvalidAttestation)
	}
	rot := teeAuth.RootOfTrust
	if len(rot.VerifiedBootKey) == 0 || isAllZeros(rot.VerifiedBootKey) {
		return nil, fmt.Errorf("%w: invalid or all-zero verifiedBootKey", ErrInvalidAttestation)
	}
	if len(rot.VerifiedBootHash) > 0 && isAllZeros(rot.VerifiedBootHash) {
		return nil, fmt.Errorf("%w: all-zero verifiedBootHash", ErrInvalidAttestation)
	}

	tv := &verdict.TrustVerdict{
		Tier:            verdict.TierVerified,
		Provider:        verdict.ProviderAndroidKeyAttestation,
		Environment:     verdict.EnvProduction,
		KeyID:           ev.KeyID,
		AppID:           appID,
		HardwareBacked:  true,
		SecurityLevel:   secLevel,
		AppIntegrity:    verdict.AppIntegrityVerified,
		DeviceIntegrity: verdict.DeviceIntegrityStrong,
		ReasonCodes:     []string{},
		VerifiedAt:      now,
	}

	bootStateLabel := "UNKNOWN"
	if !rot.DeviceLocked {
		tv.Tier = verdict.TierSuspicious
		tv.DeviceIntegrity = verdict.DeviceIntegrityCompromised
		tv.AddReason("BOOTLOADER_UNLOCKED")
	}

	switch int(rot.VerifiedBootState) {
	case VerifiedBootVerified:
		bootStateLabel = "VERIFIED"
	case VerifiedBootSelfSigned:
		bootStateLabel = "SELF_SIGNED"
		if romLabel, allowed := v.matchAllowedBootKey(rot.VerifiedBootKey); allowed {
			tv.AddReason("ALLOWLISTED_CUSTOM_ROM")
			_ = romLabel
			if tv.Tier == verdict.TierVerified && v.cfg.AllowlistedCustomROMTier != verdict.TierVerified {
				tv.Tier = v.cfg.AllowlistedCustomROMTier
			}
		} else {
			tv.Tier = verdict.TierSuspicious
			tv.DeviceIntegrity = verdict.DeviceIntegrityCompromised
			tv.AddReason("UNTRUSTED_SELF_SIGNED_ROM")
		}
	case VerifiedBootUnverified:
		bootStateLabel = "UNVERIFIED"
		tv.Tier = verdict.TierSuspicious
		tv.DeviceIntegrity = verdict.DeviceIntegrityCompromised
		tv.AddReason("VERIFIED_BOOT_UNVERIFIED")
	default:
		bootStateLabel = "FAILED"
		tv.Tier = verdict.TierInvalid
		tv.DeviceIntegrity = verdict.DeviceIntegrityCompromised
		tv.AddReason("VERIFIED_BOOT_FAILED")
	}

	// 5. Evaluate attestationApplicationId (tag 709 in softwareEnforced).
	// Keymaster 2 (API 24-25, attestationVersion < 2) lacks tag 709 -> cap at DEGRADED.
	if len(swAuth.AppIDBytes) == 0 {
		if kd.AttestationVersion < 2 {
			tv.AppIntegrity = verdict.AppIntegrityUnverified
			tv.AddReason("MISSING_ATTESTATION_APP_ID")
			if tv.Tier == verdict.TierVerified {
				tv.Tier = verdict.TierDegraded
			}
		} else {
			return nil, fmt.Errorf("%w: missing attestationApplicationId (tag 709) on attestationVersion %d", ErrInvalidAttestation, kd.AttestationVersion)
		}
	} else {
		var appIDStruct AttestationApplicationID
		if _, err := asn1.Unmarshal(swAuth.AppIDBytes, &appIDStruct); err != nil {
			return nil, fmt.Errorf("%w: parse attestationApplicationId: %v", ErrInvalidAttestation, err)
		}
		if len(appIDStruct.PackageInfos) != 1 {
			return nil, fmt.Errorf("%w: expected exactly 1 packageInfo, got %d", ErrInvalidAttestation, len(appIDStruct.PackageInfos))
		}
		pi := appIDStruct.PackageInfos[0]
		if string(pi.PackageName) != pkgCfg.PackageName {
			return nil, fmt.Errorf("%w: packageName mismatch: got %q want %q", ErrInvalidAttestation, string(pi.PackageName), pkgCfg.PackageName)
		}
		if pkgCfg.MinVersionCode > 0 && pi.Version < pkgCfg.MinVersionCode {
			tv.Tier = verdict.TierSuspicious
			tv.AppIntegrity = verdict.AppIntegrityUnverified
			tv.AddReason("APP_VERSION_OUTDATED")
		}
		if len(pkgCfg.SigningCertDigests) > 0 && !anyDigestMatches(appIDStruct.SignatureDigests, pkgCfg.SigningCertDigests) {
			return nil, fmt.Errorf("%w: APK signing certificate digest mismatch", ErrInvalidAttestation)
		}
	}

	// 6. Evaluate patch level freshness (osPatchLevel YYYYMM).
	patchLevel := 0
	if teeAuth.OSPatchLevel != nil {
		patchLevel = *teeAuth.OSPatchLevel
		if isPatchOutdated(patchLevel, now, v.cfg.MaxPatchAgeMonths) {
			tv.AddReason("OUTDATED_SECURITY_PATCH")
			if tv.Tier == verdict.TierVerified {
				tv.Tier = verdict.TierDegraded
				tv.DeviceIntegrity = verdict.DeviceIntegrityDevice
			}
		}
	}

	tv.ActionHint = verdict.DefaultActionHint(tv.Tier)

	devKey := &store.DeviceKey{
		KeyID:              ev.KeyID,
		Provider:           verdict.ProviderAndroidKeyAttestation,
		AppID:              appID,
		Environment:        verdict.EnvProduction,
		PublicKeyPKIX:      bytes.Clone(leaf.RawSubjectPublicKeyInfo),
		SecurityLevel:      secLevel,
		VerifiedBootState:  bootStateLabel,
		OSPatchLevel:       patchLevel,
		AttestationVersion: kd.AttestationVersion,
		CertSerials:        certSerials,
		CreatedAt:          now,
		UpdatedAt:          now,
	}

	return &AttestResult{
		Key:     devKey,
		Verdict: tv,
	}, nil
}

// VerifyAssertion verifies a Mode A ASN.1 DER SHA256withECDSA signature and re-checks
// the persisted cert_serials against Google's revocation status list (retroactive revocation).
func (v *Verifier) VerifyAssertion(ctx context.Context, devKey *store.DeviceKey, canonicalString string, proofB64URL string) (*verdict.TrustVerdict, error) {
	if devKey == nil || devKey.Provider != verdict.ProviderAndroidKeyAttestation {
		return nil, fmt.Errorf("%w: invalid stored key", ErrInvalidAssertion)
	}

	// Retroactive revocation re-check on persisted cert_serials.
	if len(devKey.CertSerials) > 0 {
		if revoked, ser, reason, err := v.cfg.Revocation.IsRevoked(ctx, devKey.CertSerials); err != nil {
			return nil, fmt.Errorf("revocation re-check failed: %w", err)
		} else if revoked {
			return nil, fmt.Errorf("%w: serial %s (%s)", ErrRevokedKeybox, ser, reason)
		}
	}

	sigDER, err := base64.RawURLEncoding.DecodeString(proofB64URL)
	if err != nil || len(sigDER) == 0 || len(sigDER) > 128 {
		return nil, fmt.Errorf("%w: invalid ASN.1 DER signature encoding", ErrInvalidAssertion)
	}

	pubAny, err := x509.ParsePKIXPublicKey(devKey.PublicKeyPKIX)
	if err != nil {
		return nil, fmt.Errorf("%w: parse stored public key: %v", ErrInvalidAssertion, err)
	}
	pub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: stored key is not ECDSA", ErrInvalidAssertion)
	}

	digest := sha256.Sum256([]byte(canonicalString))
	if !ecdsa.VerifyASN1(pub, digest[:], sigDER) {
		return nil, fmt.Errorf("%w: ECDSA signature verification failed", ErrInvalidAssertion)
	}

	now := v.cfg.Now().UTC()
	tier := verdict.TierVerified
	appInt := verdict.AppIntegrityVerified
	devInt := verdict.DeviceIntegrityStrong
	reasons := []string{}

	if devKey.AttestationVersion < 2 {
		tier = verdict.TierDegraded
		appInt = verdict.AppIntegrityUnverified
		reasons = append(reasons, "MISSING_ATTESTATION_APP_ID")
	}
	if devKey.VerifiedBootState == "SELF_SIGNED" {
		reasons = append(reasons, "ALLOWLISTED_CUSTOM_ROM")
		if tier == verdict.TierVerified && v.cfg.AllowlistedCustomROMTier != verdict.TierVerified {
			tier = v.cfg.AllowlistedCustomROMTier
		}
	}
	if devKey.OSPatchLevel > 0 && isPatchOutdated(devKey.OSPatchLevel, now, v.cfg.MaxPatchAgeMonths) {
		reasons = append(reasons, "OUTDATED_SECURITY_PATCH")
		if tier == verdict.TierVerified {
			tier = verdict.TierDegraded
			devInt = verdict.DeviceIntegrityDevice
		}
	}

	return &verdict.TrustVerdict{
		Tier:            tier,
		Provider:        verdict.ProviderAndroidKeyAttestation,
		Environment:     devKey.Environment,
		KeyID:           devKey.KeyID,
		AppID:           devKey.AppID,
		HardwareBacked:  true,
		SecurityLevel:   devKey.SecurityLevel,
		AppIntegrity:    appInt,
		DeviceIntegrity: devInt,
		ReasonCodes:     reasons,
		ActionHint:      verdict.DefaultActionHint(tier),
		VerifiedAt:      now,
	}, nil
}

// ParseKeyDescription parses the AOSP OID 1.3.6.1.4.1.11129.2.1.17 ASN.1 structure.
func ParseKeyDescription(extValue []byte) (*KeyDescription, *ParsedAuthList, *ParsedAuthList, error) {
	var kd KeyDescription
	rest, err := asn1.Unmarshal(extValue, &kd)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(rest) != 0 {
		return nil, nil, nil, errors.New("trailing bytes in KeyDescription")
	}
	sw, err := parseAuthList(kd.SoftwareEnforced.Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("softwareEnforced: %w", err)
	}
	tee, err := parseAuthList(kd.TEEEnforced.Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("teeEnforced: %w", err)
	}
	return &kd, sw, tee, nil
}

func parseAuthList(raw []byte) (*ParsedAuthList, error) {
	out := &ParsedAuthList{}
	cur := raw
	for len(cur) > 0 {
		var elem asn1.RawValue
		var err error
		cur, err = asn1.Unmarshal(cur, &elem)
		if err != nil {
			return nil, err
		}
		if elem.Class != asn1.ClassContextSpecific {
			continue
		}
		switch elem.Tag {
		case 1: // purpose: SET OF INTEGER
			var setRaw asn1.RawValue
			if _, err := asn1.Unmarshal(elem.Bytes, &setRaw); err == nil {
				inner := setRaw.Bytes
				for len(inner) > 0 {
					var val int
					inner, err = asn1.Unmarshal(inner, &val)
					if err != nil {
						break
					}
					out.Purposes = append(out.Purposes, val)
				}
			}
		case 2: // algorithm: INTEGER
			var val int
			if _, err := asn1.Unmarshal(elem.Bytes, &val); err == nil {
				out.Algorithm = &val
			}
		case 5: // digest: SET OF INTEGER
			var setRaw asn1.RawValue
			if _, err := asn1.Unmarshal(elem.Bytes, &setRaw); err == nil {
				inner := setRaw.Bytes
				for len(inner) > 0 {
					var val int
					inner, err = asn1.Unmarshal(inner, &val)
					if err != nil {
						break
					}
					out.Digests = append(out.Digests, val)
				}
			}
		case 10: // ecCurve: INTEGER
			var val int
			if _, err := asn1.Unmarshal(elem.Bytes, &val); err == nil {
				out.ECCurve = &val
			}
		case 702: // origin: INTEGER
			var val int
			if _, err := asn1.Unmarshal(elem.Bytes, &val); err == nil {
				out.Origin = &val
			}
		case 704: // rootOfTrust: SEQUENCE (3 or 4 fields)
			rot, err := parseRootOfTrust(elem.Bytes)
			if err != nil {
				return nil, fmt.Errorf("rootOfTrust: %w", err)
			}
			out.RootOfTrust = rot
		case 705: // osVersion
			var val int
			if _, err := asn1.Unmarshal(elem.Bytes, &val); err == nil {
				out.OSVersion = &val
			}
		case 706: // osPatchLevel (YYYYMM)
			var val int
			if _, err := asn1.Unmarshal(elem.Bytes, &val); err == nil {
				out.OSPatchLevel = &val
			}
		case 709: // attestationApplicationId (OCTET STRING containing DER AttestationApplicationId)
			var oct []byte
			if _, err := asn1.Unmarshal(elem.Bytes, &oct); err == nil {
				out.AppIDBytes = oct
			}
		case 718: // vendorPatchLevel (YYYYMMDD)
			var val int
			if _, err := asn1.Unmarshal(elem.Bytes, &val); err == nil {
				out.VendorPatchLevel = &val
			}
		case 719: // bootPatchLevel (YYYYMMDD)
			var val int
			if _, err := asn1.Unmarshal(elem.Bytes, &val); err == nil {
				out.BootPatchLevel = &val
			}
		}
	}
	return out, nil
}

func parseRootOfTrust(raw []byte) (*RootOfTrust, error) {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &seq); err != nil {
		return nil, err
	}
	var rot RootOfTrust
	cur := seq.Bytes
	var err error
	cur, err = asn1.Unmarshal(cur, &rot.VerifiedBootKey)
	if err != nil {
		return nil, err
	}
	cur, err = asn1.Unmarshal(cur, &rot.DeviceLocked)
	if err != nil {
		return nil, err
	}
	cur, err = asn1.Unmarshal(cur, &rot.VerifiedBootState)
	if err != nil {
		return nil, err
	}
	if len(cur) > 0 {
		_, err = asn1.Unmarshal(cur, &rot.VerifiedBootHash)
		if err != nil {
			return nil, err
		}
	}
	return &rot, nil
}

func verifyAndroidCertChain(certs []*x509.Certificate, roots *x509.CertPool, now time.Time) error {
	// Verify leaf signature directly against certs[1], then validate certs[1] -> roots
	// using standard x509.Verify (which strictly checks validity dates on intermediates/RKP/roots).
	// This tolerates OEM leaf NotBefore=1970 quirks while never relaxing intermediate/RKP expiry.
	leaf := certs[0]
	issuer := certs[1]
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("leaf signature check failed: %w", err)
	}

	intermediates := x509.NewCertPool()
	for i := 2; i < len(certs); i++ {
		intermediates.AddCert(certs[i])
	}
	if _, err := issuer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return err
	}
	return nil
}

func extractNonRootSerials(certs []*x509.Certificate) []string {
	serials := make([]string, 0, len(certs))
	// Exclude self-signed root if included as last element.
	limit := len(certs)
	if limit > 1 && bytes.Equal(certs[limit-1].RawIssuer, certs[limit-1].RawSubject) {
		limit--
	}
	for i := 0; i < limit; i++ {
		if certs[i].SerialNumber != nil {
			// Google's revocation JSON uses lowercase hex without leading zeros.
			serials = append(serials, strings.ToLower(certs[i].SerialNumber.Text(16)))
		}
	}
	return serials
}

func findAttestationExtension(cert *x509.Certificate) []byte {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(OIDAndroidKeyAttestation) {
			return ext.Value
		}
	}
	return nil
}

func (v *Verifier) matchAllowedBootKey(key []byte) (string, bool) {
	if len(v.cfg.AllowedVerifiedBootKeys) == 0 {
		return "", false
	}
	rawHex := hex.EncodeToString(key)
	if lbl, ok := v.cfg.AllowedVerifiedBootKeys[rawHex]; ok {
		return lbl, true
	}
	sum := sha256.Sum256(key)
	sumHex := hex.EncodeToString(sum[:])
	if lbl, ok := v.cfg.AllowedVerifiedBootKeys[sumHex]; ok {
		return lbl, true
	}
	return "", false
}

func anyDigestMatches(certDigests [][]byte, allowedHex []string) bool {
	for _, raw := range certDigests {
		got := hex.EncodeToString(raw)
		for _, want := range allowedHex {
			if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
				return true
			}
		}
	}
	return false
}

func isAllZeros(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func isPatchOutdated(yyyymm int, now time.Time, maxMonths int) bool {
	year := yyyymm / 100
	month := yyyymm % 100
	if year < 2015 || month < 1 || month > 12 {
		return false
	}
	patchDate := time.Date(year, time.Month(month), 1, 0, 0, 0, 0, time.UTC)
	cutoff := now.AddDate(0, -maxMonths, 0)
	return patchDate.Before(cutoff)
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// InspectCertChain decodes an Android Key Attestation leaf cert for CLI diagnostics (`attestkit inspect`).
func InspectCertChain(leafDER []byte) (map[string]any, error) {
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, err
	}
	ext := findAttestationExtension(leaf)
	if ext == nil {
		return nil, errors.New("certificate does not contain OID 1.3.6.1.4.1.11129.2.1.17")
	}
	kd, sw, tee, err := ParseKeyDescription(ext)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"subject":                    leaf.Subject.String(),
		"serial_hex":                 strings.ToLower(leaf.SerialNumber.Text(16)),
		"attestation_version":        kd.AttestationVersion,
		"attestation_security_level": int(kd.AttestationSecurityLevel),
		"keymaster_version":          kd.KeymasterVersion,
		"keymaster_security_level":   int(kd.KeymasterSecurityLevel),
		"challenge_hex":              hex.EncodeToString(kd.AttestationChallenge),
		"tee_origin":                 tee.Origin,
		"tee_os_patch_level":         tee.OSPatchLevel,
		"has_app_id_tag_709":         len(sw.AppIDBytes) > 0,
	}
	if tee.RootOfTrust != nil {
		out["root_of_trust"] = map[string]any{
			"device_locked":       tee.RootOfTrust.DeviceLocked,
			"verified_boot_state": int(tee.RootOfTrust.VerifiedBootState),
			"verified_boot_key":   hex.EncodeToString(tee.RootOfTrust.VerifiedBootKey),
		}
	}
	return out, nil
}
