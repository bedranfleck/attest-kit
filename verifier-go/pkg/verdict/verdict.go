// Package verdict defines the normalized TrustVerdict model, error codes,
// and declarative route/policy evaluation for AttestKit.
package verdict

import (
	"slices"
	"time"
)

// Provider identifies an attestation mechanism.
type Provider string

const (
	ProviderIOSAppAttest          Provider = "ios_app_attest"
	ProviderAndroidKeyAttestation Provider = "android_key_attestation"
	ProviderAndroidPlayIntegrity  Provider = "android_play_integrity"
	ProviderMock                  Provider = "mock"
)

// Valid reports whether p is a recognized AttestKit provider.
func (p Provider) Valid() bool {
	switch p {
	case ProviderIOSAppAttest, ProviderAndroidKeyAttestation, ProviderAndroidPlayIntegrity, ProviderMock:
		return true
	default:
		return false
	}
}

// IsKeyBased reports whether the provider registers durable hardware keys.
func (p Provider) IsKeyBased() bool {
	switch p {
	case ProviderIOSAppAttest, ProviderAndroidKeyAttestation, ProviderMock:
		return true
	default:
		return false
	}
}

// Tier represents the normalized risk classification of a verification result.
type Tier string

const (
	TierVerified         Tier = "VERIFIED"
	TierDegraded         Tier = "DEGRADED"
	TierUpstreamFailOpen Tier = "UPSTREAM_FAIL_OPEN"
	TierSuspicious       Tier = "SUSPICIOUS"
	TierInvalid          Tier = "INVALID"
)

// Rank returns an ordering value for standard tiers. UPSTREAM_FAIL_OPEN is
// handled explicitly and never silently satisfies DEGRADED/VERIFIED.
func (t Tier) Rank() int {
	switch t {
	case TierVerified:
		return 3
	case TierDegraded:
		return 2
	case TierSuspicious:
		return 1
	default:
		return 0
	}
}

// Satisfies reports whether verdict tier t satisfies a route's minTier requirement.
// UPSTREAM_FAIL_OPEN only passes when allowFailOpen is explicitly true.
func (t Tier) Satisfies(minTier Tier, allowFailOpen bool) bool {
	if t == TierInvalid {
		return false
	}
	if t == TierUpstreamFailOpen {
		return allowFailOpen
	}
	return t.Rank() >= minTier.Rank()
}

// Environment identifies the cryptographically derived build environment.
type Environment string

const (
	EnvProduction Environment = "production"
	EnvSandbox    Environment = "sandbox"
	EnvMock       Environment = "mock"
)

// SecurityLevel identifies the hardware backing level of the attested key/device.
type SecurityLevel string

const (
	SecurityLevelSecureEnclave SecurityLevel = "SECURE_ENCLAVE"
	SecurityLevelStrongBox     SecurityLevel = "STRONGBOX"
	SecurityLevelTEE           SecurityLevel = "TEE"
	SecurityLevelPlayManaged   SecurityLevel = "PLAY_MANAGED"
	SecurityLevelSoftware      SecurityLevel = "SOFTWARE"
	SecurityLevelUnknown       SecurityLevel = "UNKNOWN"
)

// AppIntegrity summarizes app binary authenticity.
type AppIntegrity string

const (
	AppIntegrityVerified     AppIntegrity = "VERIFIED"
	AppIntegrityUnverified   AppIntegrity = "UNVERIFIED"
	AppIntegrityUnrecognized AppIntegrity = "UNRECOGNIZED"
	AppIntegrityUnknown      AppIntegrity = "UNKNOWN"
)

// DeviceIntegrity summarizes hardware/OS integrity.
type DeviceIntegrity string

const (
	DeviceIntegrityStrong      DeviceIntegrity = "STRONG"
	DeviceIntegrityDevice      DeviceIntegrity = "DEVICE"
	DeviceIntegrityBasic       DeviceIntegrity = "BASIC"
	DeviceIntegrityVirtual     DeviceIntegrity = "VIRTUAL"
	DeviceIntegrityCompromised DeviceIntegrity = "COMPROMISED"
	DeviceIntegrityUnknown     DeviceIntegrity = "UNKNOWN"
)

// ActionHint advises the host application on friction/enforcement action.
type ActionHint string

const (
	ActionAllow      ActionHint = "ALLOW"
	ActionStepUpAuth ActionHint = "STEP_UP_AUTH"
	ActionReview     ActionHint = "REVIEW"
	ActionBlock      ActionHint = "BLOCK"
)

// RemediationHint identifies an optional client-side recovery flow.
type RemediationHint string

const (
	RemediationNone                 RemediationHint = "NONE"
	RemediationReattest             RemediationHint = "REATTEST"
	RemediationPlayGetIntegrity     RemediationHint = "PLAY_GET_INTEGRITY"
	RemediationPlayGetStrong        RemediationHint = "PLAY_GET_STRONG_INTEGRITY"
	RemediationPlayGetLicensed      RemediationHint = "PLAY_GET_LICENSED"
	RemediationPlayCloseAccessRisk  RemediationHint = "PLAY_CLOSE_ACCESS_RISK"
)

// ErrorCode is the standardized wire error code returned in X-Attest-Error.
type ErrorCode string

const (
	ErrCodeMissingProof        ErrorCode = "MISSING_PROOF"
	ErrCodeInvalidProof        ErrorCode = "INVALID_PROOF"
	ErrCodeChallengeExpired    ErrorCode = "CHALLENGE_EXPIRED"
	ErrCodeChallengeReplayed   ErrorCode = "CHALLENGE_REPLAYED"
	ErrCodeReattestRequired    ErrorCode = "REATTEST_REQUIRED"
	ErrCodeProviderNotAllowed  ErrorCode = "PROVIDER_NOT_ALLOWED"
	ErrCodeTierInsufficient    ErrorCode = "TIER_INSUFFICIENT"
	ErrCodePayloadTooLarge     ErrorCode = "PAYLOAD_TOO_LARGE"
	ErrCodeKeyConflict         ErrorCode = "KEY_CONFLICT"
	ErrCodeRateLimited         ErrorCode = "RATE_LIMITED"
	ErrCodeUpstreamUnavailable ErrorCode = "UPSTREAM_UNAVAILABLE"
)

// TrustVerdict is the uniform output emitted by all AttestKit providers and verifiers.
type TrustVerdict struct {
	Tier            Tier            `json:"tier"`
	Provider        Provider        `json:"provider"`
	Environment     Environment     `json:"environment"`
	KeyID           string          `json:"key_id,omitempty"`
	AppID           string          `json:"app_id,omitempty"`
	HardwareBacked  bool            `json:"hardware_backed"`
	SecurityLevel   SecurityLevel   `json:"security_level,omitempty"`
	AppIntegrity    AppIntegrity    `json:"app_integrity"`
	DeviceIntegrity DeviceIntegrity `json:"device_integrity"`
	ReasonCodes     []string        `json:"reason_codes"`
	ActionHint      ActionHint      `json:"action_hint"`
	RemediationHint RemediationHint `json:"remediation_hint,omitempty"`
	Enforced        bool            `json:"enforced"`
	CorrelationID   string          `json:"correlation_id,omitempty"`
	VerifiedAt      time.Time       `json:"verified_at"`
}

// AddReason appends a unique uppercase reason code.
func (v *TrustVerdict) AddReason(code string) {
	if code == "" {
		return
	}
	if !slices.Contains(v.ReasonCodes, code) {
		v.ReasonCodes = append(v.ReasonCodes, code)
	}
}

// DefaultActionHint maps a verdict tier to its default ActionHint.
func DefaultActionHint(tier Tier) ActionHint {
	switch tier {
	case TierVerified:
		return ActionAllow
	case TierDegraded, TierUpstreamFailOpen:
		return ActionStepUpAuth
	case TierSuspicious:
		return ActionReview
	default:
		return ActionBlock
	}
}
