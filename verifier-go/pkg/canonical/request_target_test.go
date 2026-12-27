package canonical_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
)

func TestRawRequestTargetAndProxyHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://api.example.com/transfers?a=1", nil)
	req.RequestURI = "/transfers?a=1"
	req.Header.Set("X-Envoy-Original-Path", "/api/v1/transfers?a=1")
	req.Header.Set("X-Original-URI", "/orig/transfers?a=1")

	// Untrusted proxy headers ignored; per-route pathPrefix restored.
	if got := canonical.RawRequestTarget(req, false, "/v1"); got != "/v1/transfers?a=1" {
		t.Fatalf("expected /v1/transfers?a=1, got %q", got)
	}
	// Trusted proxy headers prefer X-Envoy-Original-Path over X-Original-URI.
	if got := canonical.RawRequestTarget(req, true, ""); got != "/api/v1/transfers?a=1" {
		t.Fatalf("expected X-Envoy-Original-Path, got %q", got)
	}
	req.Header.Del("X-Envoy-Original-Path")
	if got := canonical.RawRequestTarget(req, true, ""); got != "/orig/transfers?a=1" {
		t.Fatalf("expected X-Original-URI, got %q", got)
	}
	if got := canonical.PathOnly("/v1/items?a=1&b=2"); got != "/v1/items" {
		t.Fatalf("unexpected PathOnly: %q", got)
	}
}
