// Package httpmw provides composable net/http middleware (RequireProof, RequireSession,
// PolicyMiddleware) and control-plane HTTP handlers (/v1/challenges, /v1/attest,
// /v1/sessions, /v1/verify, /.well-known/jwks.json, /healthz).
package httpmw

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/challenge"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verifier"
)

type ctxKey struct{}

// VerdictFromContext retrieves the verified TrustVerdict attached by AttestKit middleware.
func VerdictFromContext(ctx context.Context) (*verdict.TrustVerdict, bool) {
	v, ok := ctx.Value(ctxKey{}).(*verdict.TrustVerdict)
	return v, ok
}

// WithVerdict returns a derived context holding v.
func WithVerdict(ctx context.Context, v *verdict.TrustVerdict) context.Context {
	return context.WithValue(ctx, ctxKey{}, v)
}

// RequireProof wraps a single Go net/http handler requiring Mode A cryptographic proof.
func RequireProof(engine *verifier.Engine, route verdict.RoutePolicy, next http.Handler) http.Handler {
	route.Mode = verdict.ModeProof
	if route.Enforcement == "" {
		route.Enforcement = verdict.EnforcementEnforce
	}
	if route.MissingHeaders == "" {
		route.MissingHeaders = verdict.MissingHeadersReject
	}
	if route.MinTier == "" {
		route.MinTier = verdict.TierVerified
	}
	if route.MaxBodyBytes <= 0 {
		route.MaxBodyBytes = verdict.DefaultMaxBodyBytes
	}
	return routeHandler(engine, &route, true, false, next)
}

// RequireSession wraps a single Go net/http handler requiring a Mode B ES256 session JWT.
func RequireSession(engine *verifier.Engine, route verdict.RoutePolicy, next http.Handler) http.Handler {
	route.Mode = verdict.ModeSession
	if route.Enforcement == "" {
		route.Enforcement = verdict.EnforcementEnforce
	}
	if route.MissingHeaders == "" {
		route.MissingHeaders = verdict.MissingHeadersReject
	}
	if route.MinTier == "" {
		route.MinTier = verdict.TierDegraded
	}
	return routeHandler(engine, &route, true, false, next)
}

// PolicyMiddleware enforces a compiled declarative Policy across all incoming HTTP requests.
func PolicyMiddleware(engine *verifier.Engine, policy *verdict.Policy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Always strip client-supplied verdict headers before verification to prevent spoofing.
		StripVerdictHeaders(r.Header)

		rawURI := canonical.RawRequestTarget(r, policy.Defaults.TrustProxyHeaders, "")
		if policy.RejectDotSegments() {
			if err := canonical.ValidateRequestPath(rawURI); err != nil {
				writeErrorJSON(w, http.StatusBadRequest, verdict.ErrCodeInvalidProof, err.Error(), "", "", 0)
				return
			}
		}

		route, matched := policy.Match(r.Method, canonical.PathOnly(rawURI))
		if !matched {
			switch policy.Defaults.UnmatchedRoute {
			case verdict.UnmatchedPassThrough:
				next.ServeHTTP(w, r)
				return
			case verdict.UnmatchedShadow:
				next.ServeHTTP(w, r)
				return
			default:
				writeErrorJSON(w, http.StatusForbidden, verdict.ErrCodeMissingProof, "no attestation policy matched route", "", "", 0)
				return
			}
		}

		routeHandler(engine, route, policy.RejectDotSegments(), policy.Defaults.TrustProxyHeaders, next).ServeHTTP(w, r)
	})
}

func routeHandler(engine *verifier.Engine, route *verdict.RoutePolicy, rejectDotSegments, trustProxyHeaders bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		StripVerdictHeaders(r.Header)

		var rawBody []byte
		// Only read body bytes when Mode A proof is active; validate Content-Length before buffering.
		if route.Mode != verdict.ModeSession && r.Header.Get("X-Attest-Mode") != string(verdict.ModeSession) {
			maxBytes := route.MaxBodyBytes
			if maxBytes <= 0 {
				maxBytes = verdict.DefaultMaxBodyBytes
			}
			if r.ContentLength > maxBytes {
				writeErrorJSON(w, http.StatusRequestEntityTooLarge, verdict.ErrCodePayloadTooLarge, "request body exceeds max_body_bytes", "", "", 0)
				return
			}
			if r.Body != nil {
				limited := io.LimitReader(r.Body, maxBytes+1)
				body, err := io.ReadAll(limited)
				if err != nil {
					writeErrorJSON(w, http.StatusBadRequest, verdict.ErrCodeInvalidProof, "failed to read request body", "", "", 0)
					return
				}
				if int64(len(body)) > maxBytes {
					writeErrorJSON(w, http.StatusRequestEntityTooLarge, verdict.ErrCodePayloadTooLarge, "request body exceeds max_body_bytes", "", "", 0)
					return
				}
				rawBody = body
				r.Body = io.NopCloser(bytes.NewReader(rawBody))
			}
		}

		rawURI := canonical.RawRequestTarget(r, trustProxyHeaders, route.PathPrefix)
		res := engine.VerifyRequest(r.Context(), verifier.RequestInput{
			Method:        r.Method,
			Host:          r.Host,
			RawRequestURI: rawURI,
			ContentType:   r.Header.Get("Content-Type"),
			Authorization: r.Header.Get("Authorization"),
			RawBody:       rawBody,
			Headers:       r.Header,
		}, route, rejectDotSegments)

		if !res.Allowed {
			rem := ""
			if res.Verdict != nil && res.Verdict.RemediationHint != "" && res.Verdict.RemediationHint != verdict.RemediationNone {
				rem = string(res.Verdict.RemediationHint)
			}
			corr := ""
			if res.Verdict != nil {
				corr = res.Verdict.CorrelationID
			}
			writeErrorJSON(w, res.Status, res.ErrorCode, res.ErrorMessage, rem, corr, res.RetryAfter)
			return
		}

		InjectVerdictHeaders(r.Header, res.Verdict, res.VerdictToken)
		next.ServeHTTP(w, r.WithContext(WithVerdict(r.Context(), res.Verdict)))
	})
}

// StripVerdictHeaders removes any untrusted client-injected X-Attest-Verdict-* headers.
func StripVerdictHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-attest-verdict") {
			h.Del(k)
		}
	}
}

// InjectVerdictHeaders sets authoritative verdict headers on forwarded upstream requests.
func InjectVerdictHeaders(h http.Header, tv *verdict.TrustVerdict, verdictToken string) {
	if tv == nil {
		return
	}
	h.Set("X-Attest-Verdict-Tier", string(tv.Tier))
	h.Set("X-Attest-Verdict-Provider", string(tv.Provider))
	h.Set("X-Attest-Verdict-Enforced", strconv.FormatBool(tv.Enforced))
	h.Set("X-Attest-Verdict-Action", string(tv.ActionHint))
	if len(tv.ReasonCodes) > 0 {
		h.Set("X-Attest-Verdict-Reasons", strings.Join(tv.ReasonCodes, ","))
	}
	if tv.CorrelationID != "" {
		h.Set("X-Attest-Correlation-Id", tv.CorrelationID)
	}
	if verdictToken != "" {
		h.Set("X-Attest-Verdict-Token", verdictToken)
	}
}

// ControlPlaneHandler returns an http.Handler serving /v1/challenges, /v1/attest,
// /v1/sessions, /v1/verify, /.well-known/jwks.json, and /healthz.
func ControlPlaneHandler(engine *verifier.Engine, policy *verdict.Policy) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		body, etag, err := engine.JWKSJSON()
		if err != nil {
			writeErrorJSON(w, http.StatusInternalServerError, verdict.ErrCodeUpstreamUnavailable, "failed to render jwks", "", "", 0)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})

	mux.HandleFunc("POST /v1/challenges", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Purpose  challenge.Purpose `json:"purpose"`
			Provider verdict.Provider  `json:"provider"`
			KeyID    string            `json:"key_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			writeErrorJSON(w, http.StatusBadRequest, verdict.ErrCodeInvalidProof, "invalid JSON body", "", "", 0)
			return
		}
		issued, err := engine.IssueChallenge(req.Purpose, req.Provider, req.KeyID)
		if err != nil {
			writeErrorJSON(w, http.StatusBadRequest, verdict.ErrCodeInvalidProof, err.Error(), "", "", 0)
			return
		}
		writeJSON(w, http.StatusOK, issued)
	})

	mux.HandleFunc("POST /v1/attest", func(w http.ResponseWriter, r *http.Request) {
		var req verifier.AttestRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&req); err != nil {
			writeErrorJSON(w, http.StatusBadRequest, verdict.ErrCodeInvalidProof, "invalid JSON body", "", "", 0)
			return
		}
		resp, errRes := engine.Attest(r.Context(), req)
		if errRes != nil {
			writeErrorJSON(w, errRes.Status, errRes.Code, errRes.Message, string(errRes.RemediationHint), errRes.CorrelationID, errRes.RetryAfterSec)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("POST /v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		if err != nil {
			writeErrorJSON(w, http.StatusBadRequest, verdict.ErrCodeInvalidProof, "failed to read body", "", "", 0)
			return
		}
		tok, exp, tv, errRes := engine.MintSession(r.Context(), verifier.RequestInput{
			Method:        r.Method,
			Host:          r.Host,
			RawRequestURI: canonical.RawRequestTarget(r, false, ""),
			ContentType:   r.Header.Get("Content-Type"),
			Authorization: r.Header.Get("Authorization"),
			RawBody:       body,
			Headers:       r.Header,
		})
		if errRes != nil {
			writeErrorJSON(w, errRes.Status, errRes.Code, errRes.Message, string(errRes.RemediationHint), errRes.CorrelationID, errRes.RetryAfterSec)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"session_token":      tok,
			"session_expires_at": exp,
			"verdict":            tv,
		})
	})

	mux.HandleFunc("POST /v1/verify", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method     string            `json:"method"`
			Host       string            `json:"host"`
			RequestURI string            `json:"request_uri"`
			Headers    map[string]string `json:"headers"`
			BodyBase64 string            `json:"body_base64"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2*1024*1024)).Decode(&req); err != nil {
			writeErrorJSON(w, http.StatusBadRequest, verdict.ErrCodeInvalidProof, "invalid JSON body", "", "", 0)
			return
		}
		var rawBody []byte
		if req.BodyBase64 != "" {
			var err error
			rawBody, err = base64.StdEncoding.DecodeString(req.BodyBase64)
			if err != nil {
				writeErrorJSON(w, http.StatusBadRequest, verdict.ErrCodeInvalidProof, "invalid body_base64", "", "", 0)
				return
			}
		}
		hdrs := make(http.Header, len(req.Headers))
		for k, v := range req.Headers {
			hdrs.Set(k, v)
		}
		StripVerdictHeaders(hdrs)

		if policy == nil {
			writeErrorJSON(w, http.StatusInternalServerError, verdict.ErrCodeUpstreamUnavailable, "policy not configured", "", "", 0)
			return
		}
		route, matched := policy.Match(req.Method, canonical.PathOnly(req.RequestURI))
		if !matched {
			writeJSON(w, http.StatusOK, map[string]any{
				"allowed":     policy.Defaults.UnmatchedRoute == verdict.UnmatchedPassThrough,
				"status_code": http.StatusForbidden,
				"error_code":  verdict.ErrCodeMissingProof,
			})
			return
		}
		res := engine.VerifyRequest(r.Context(), verifier.RequestInput{
			Method:        req.Method,
			Host:          req.Host,
			RawRequestURI: req.RequestURI,
			ContentType:   hdrs.Get("Content-Type"),
			Authorization: hdrs.Get("Authorization"),
			RawBody:       rawBody,
			Headers:       hdrs,
		}, route, policy.RejectDotSegments())

		writeJSON(w, http.StatusOK, map[string]any{
			"allowed":       res.Allowed,
			"status_code":   res.Status,
			"error_code":    res.ErrorCode,
			"verdict":       res.Verdict,
			"verdict_token": res.VerdictToken,
		})
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErrorJSON(w http.ResponseWriter, status int, code verdict.ErrorCode, msg, remediation, corrID string, retryAfter int) {
	w.Header().Set("Content-Type", "application/json")
	if code != "" {
		w.Header().Set("X-Attest-Error", string(code))
	}
	if remediation != "" && remediation != string(verdict.RemediationNone) {
		w.Header().Set("X-Attest-Remediation", remediation)
	}
	if corrID != "" {
		w.Header().Set("X-Attest-Correlation-Id", corrID)
	}
	if retryAfter > 0 {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":            code,
		"message":          msg,
		"remediation_hint": remediation,
		"correlation_id":   corrID,
	})
}
