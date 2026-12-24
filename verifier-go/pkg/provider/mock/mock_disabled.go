//go:build !attestkit_mock

// Package mock is disabled in production builds (requires -tags attestkit_mock).
package mock

import (
	"encoding/json"
	"errors"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

// Enabled is false unless compiled with -tags attestkit_mock.
const Enabled = false

// ErrMockDisabled is returned whenever mock verification is attempted in a production build.
var ErrMockDisabled = errors.New("mock provider is compiled out of production builds (rebuild with -tags attestkit_mock)")

// Verifier is a no-op stub when compiled without attestkit_mock.
type Verifier struct{}

// New always fails in production builds.
func New() (*Verifier, error) {
	return nil, ErrMockDisabled
}

// VerifyAttestation always fails in production builds.
func (v *Verifier) VerifyAttestation(_ string, _ json.RawMessage) (*store.DeviceKey, *verdict.TrustVerdict, error) {
	return nil, nil, ErrMockDisabled
}

// VerifyAssertion always fails in production builds.
func (v *Verifier) VerifyAssertion(_ *store.DeviceKey, _, _ string) (*verdict.TrustVerdict, error) {
	return nil, ErrMockDisabled
}
