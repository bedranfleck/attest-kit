package verdict

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Mode selects the verification protocol mode on a route.
type Mode string

const (
	ModeProof   Mode = "proof"
	ModeSession Mode = "session"
	ModeEither  Mode = "either"
)

// Enforcement controls whether failures block requests or are observe-only.
type Enforcement string

const (
	EnforcementEnforce Enforcement = "enforce"
	EnforcementShadow  Enforcement = "shadow"
)

// MissingHeadersBehavior controls how legacy clients lacking X-Attest-* headers are handled.
type MissingHeadersBehavior string

const (
	MissingHeadersReject      MissingHeadersBehavior = "reject"
	MissingHeadersDegrade     MissingHeadersBehavior = "degrade"
	MissingHeadersAllowLegacy MissingHeadersBehavior = "allow_legacy"
)

// UnmatchedRouteBehavior controls what happens when no route rule matches.
type UnmatchedRouteBehavior string

const (
	UnmatchedFailClosed  UnmatchedRouteBehavior = "fail_closed"
	UnmatchedPassThrough UnmatchedRouteBehavior = "pass_through"
	UnmatchedShadow      UnmatchedRouteBehavior = "shadow"
)

// DefaultMaxBodyBytes is the default 256 KiB cap for Mode A body hashing.
const DefaultMaxBodyBytes int64 = 256 * 1024

// PolicyDefaults defines global policy defaults.
type PolicyDefaults struct {
	MaxBodyBytes      int64                  `yaml:"max_body_bytes" json:"max_body_bytes"`
	RejectDotSegments *bool                  `yaml:"reject_dot_segments" json:"reject_dot_segments"`
	TrustProxyHeaders bool                   `yaml:"trust_proxy_headers" json:"trust_proxy_headers"`
	UnmatchedRoute    UnmatchedRouteBehavior `yaml:"unmatched_route" json:"unmatched_route"`
}

// RoutePolicy defines verification requirements for a matched route.
type RoutePolicy struct {
	Match             string                 `yaml:"match" json:"match"`
	Enforcement       Enforcement            `yaml:"enforcement" json:"enforcement"`
	MissingHeaders    MissingHeadersBehavior `yaml:"missing_headers" json:"missing_headers"`
	Mode              Mode                   `yaml:"mode" json:"mode"`
	BindAuthorization bool                   `yaml:"bind_authorization" json:"bind_authorization"`
	AllowedProviders  []Provider             `yaml:"allowed_providers" json:"allowed_providers"`
	MinTier           Tier                   `yaml:"min_tier" json:"min_tier"`
	AllowFailOpen     bool                   `yaml:"allow_fail_open" json:"allow_fail_open"`
	AllowSandbox      bool                   `yaml:"allow_sandbox" json:"allow_sandbox"`
	MaxBodyBytes      int64                  `yaml:"max_body_bytes" json:"max_body_bytes"`
	PathPrefix        string                 `yaml:"path_prefix" json:"path_prefix"`
}

// Policy holds global defaults and route rules.
type Policy struct {
	Defaults PolicyDefaults `yaml:"defaults" json:"defaults"`
	Routes   []RoutePolicy  `yaml:"routes" json:"routes"`

	mux *http.ServeMux
}

// ParsePolicyYAML parses, normalizes, and compiles a Policy from YAML bytes.
func ParsePolicyYAML(data []byte) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	if err := p.Compile(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Compile validates and compiles Go 1.22 ServeMux route patterns for fast matching.
func (p *Policy) Compile() error {
	if p.Defaults.MaxBodyBytes <= 0 {
		p.Defaults.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if p.Defaults.RejectDotSegments == nil {
		t := true
		p.Defaults.RejectDotSegments = &t
	}
	if p.Defaults.UnmatchedRoute == "" {
		p.Defaults.UnmatchedRoute = UnmatchedFailClosed
	}

	mux := http.NewServeMux()
	for i := range p.Routes {
		r := &p.Routes[i]
		if strings.TrimSpace(r.Match) == "" {
			return fmt.Errorf("route[%d]: match is required", i)
		}
		if r.Enforcement == "" {
			r.Enforcement = EnforcementEnforce
		}
		if r.MissingHeaders == "" {
			r.MissingHeaders = MissingHeadersReject
		}
		if r.Mode == "" {
			r.Mode = ModeProof
		}
		if r.MinTier == "" {
			r.MinTier = TierVerified
		}
		if r.MaxBodyBytes <= 0 {
			r.MaxBodyBytes = p.Defaults.MaxBodyBytes
		}
		for _, prov := range r.AllowedProviders {
			if !prov.Valid() {
				return fmt.Errorf("route[%d] %q: unknown provider %q", i, r.Match, prov)
			}
		}

		idx := i
		if err := registerRouteSafe(mux, r.Match, idx); err != nil {
			return fmt.Errorf("route[%d] %q: %w", i, r.Match, err)
		}
	}
	p.mux = mux
	return nil
}

func registerRouteSafe(mux *http.ServeMux, pattern string, routeIdx int) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("invalid route pattern: %v", rec)
		}
	}()
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Route-Idx", fmt.Sprintf("%d", routeIdx))
	})
	return nil
}

// RejectDotSegments returns whether dot-segment/encoded-slash path rejection is enabled.
func (p *Policy) RejectDotSegments() bool {
	if p.Defaults.RejectDotSegments == nil {
		return true
	}
	return *p.Defaults.RejectDotSegments
}

// Match finds the most specific RoutePolicy matching method and normalized path.
func (p *Policy) Match(method, path string) (*RoutePolicy, bool) {
	if p.mux == nil {
		if err := p.Compile(); err != nil {
			return nil, false
		}
	}
	req, err := http.NewRequest(strings.ToUpper(method), "http://localhost"+path, nil)
	if err != nil {
		return nil, false
	}
	h, pattern := p.mux.Handler(req)
	if pattern == "" || h == nil {
		return nil, false
	}
	for i := range p.Routes {
		if p.Routes[i].Match == pattern {
			return &p.Routes[i], true
		}
	}
	return nil, false
}

// AllowsProvider reports whether the route allows the given provider.
// If AllowedProviders is empty, all non-mock providers are allowed.
func (r *RoutePolicy) AllowsProvider(prov Provider) bool {
	if len(r.AllowedProviders) == 0 {
		return prov != ProviderMock && prov.Valid()
	}
	return slices.Contains(r.AllowedProviders, prov)
}

// Evaluate checks a verified TrustVerdict against a RoutePolicy and returns
// whether the request should be allowed, along with any error code and HTTP status.
func (r *RoutePolicy) Evaluate(v *TrustVerdict) (allowed bool, status int, errCode ErrorCode) {
	if r.Enforcement == EnforcementShadow {
		v.Enforced = false
	} else {
		v.Enforced = true
	}

	if v.Provider != "" && !r.AllowsProvider(v.Provider) {
		v.AddReason("PROVIDER_NOT_ALLOWED")
		if r.Enforcement == EnforcementShadow {
			return true, http.StatusOK, ""
		}
		return false, http.StatusForbidden, ErrCodeProviderNotAllowed
	}

	if (v.Environment == EnvSandbox || v.Environment == EnvMock) && !r.AllowSandbox {
		v.AddReason("SANDBOX_DISALLOWED")
		v.Tier = TierSuspicious
		v.ActionHint = ActionBlock
		if r.Enforcement == EnforcementShadow {
			return true, http.StatusOK, ""
		}
		return false, http.StatusForbidden, ErrCodeTierInsufficient
	}

	if !v.Tier.Satisfies(r.MinTier, r.AllowFailOpen) {
		if r.Enforcement == EnforcementShadow {
			return true, http.StatusOK, ""
		}
		if v.Tier == TierInvalid {
			return false, http.StatusUnauthorized, ErrCodeInvalidProof
		}
		if v.Tier == TierUpstreamFailOpen {
			return false, http.StatusServiceUnavailable, ErrCodeUpstreamUnavailable
		}
		return false, http.StatusForbidden, ErrCodeTierInsufficient
	}

	return true, http.StatusOK, ""
}
