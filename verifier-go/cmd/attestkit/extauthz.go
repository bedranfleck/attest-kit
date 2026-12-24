package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verifier"
)

// extAuthzServer implements Envoy ext_authz v3 gRPC with hardened body-truncation
// detection and header-spoofing mitigation.
type extAuthzServer struct {
	engine *verifier.Engine
	policy *verdict.Policy
}

func (s *extAuthzServer) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	httpReq := req.GetAttributes().GetRequest().GetHttp()
	if httpReq == nil {
		return deniedResponse(http.StatusBadRequest, verdict.ErrCodeInvalidProof, "missing HTTP request attributes", "", "", 0), nil
	}

	hdrs := make(http.Header, len(httpReq.GetHeaders()))
	var verdictHeadersToStrip []string
	for k, v := range httpReq.GetHeaders() {
		if strings.HasPrefix(strings.ToLower(k), "x-attest-verdict") {
			verdictHeadersToStrip = append(verdictHeadersToStrip, k)
			continue // Never pass client-injected verdict headers to verifier or upstream.
		}
		hdrs.Set(k, v)
	}

	rawURI := httpReq.GetPath()
	if s.policy.Defaults.TrustProxyHeaders {
		if orig := hdrs.Get("X-Envoy-Original-Path"); orig != "" {
			rawURI = orig
		}
	}
	if s.policy.RejectDotSegments() {
		if err := canonical.ValidateRequestPath(rawURI); err != nil {
			return deniedResponse(http.StatusBadRequest, verdict.ErrCodeInvalidProof, err.Error(), "", "", 0), nil
		}
	}

	route, matched := s.policy.Match(httpReq.GetMethod(), canonical.PathOnly(rawURI))
	if !matched {
		if s.policy.Defaults.UnmatchedRoute == verdict.UnmatchedPassThrough || s.policy.Defaults.UnmatchedRoute == verdict.UnmatchedShadow {
			return &authv3.CheckResponse{
				Status: &status.Status{Code: int32(codes.OK)},
				HttpResponse: &authv3.CheckResponse_OkResponse{
					OkResponse: &authv3.OkHttpResponse{
						HeadersToRemove: verdictHeadersToStrip,
					},
				},
			}, nil
		}
		return deniedResponse(http.StatusForbidden, verdict.ErrCodeMissingProof, "no attestation policy matched route", "", "", 0), nil
	}

	// Read raw binary body bytes (requires pack_as_bytes: true in Envoy ext_authz config).
	rawBody := httpReq.GetRawBody()
	if len(rawBody) == 0 && len(httpReq.GetBody()) > 0 {
		// Reject misconfigured pack_as_bytes: false to prevent UTF-8 mangling on binary payloads.
		return deniedResponse(http.StatusInternalServerError, verdict.ErrCodeInvalidProof, "envoy ext_authz must enable pack_as_bytes: true", "", "", 0), nil
	}

	// Detect Envoy allow_partial_message: true truncation (prefix-signing bypass defense).
	if route.Mode != verdict.ModeSession && hdrs.Get("X-Attest-Mode") != string(verdict.ModeSession) {
		if clStr := hdrs.Get("Content-Length"); clStr != "" {
			if cl, err := strconv.ParseInt(clStr, 10, 64); err == nil {
				if cl > route.MaxBodyBytes {
					return deniedResponse(http.StatusRequestEntityTooLarge, verdict.ErrCodePayloadTooLarge, "request body exceeds max_body_bytes", "", "", 0), nil
				}
				if cl > int64(len(rawBody)) {
					return deniedResponse(http.StatusRequestEntityTooLarge, verdict.ErrCodePayloadTooLarge, "partial body detected from Envoy ext_authz; require allow_partial_message: false", "", "", 0), nil
				}
			}
		}
	}

	if route.PathPrefix != "" {
		prefix := "/" + strings.Trim(route.PathPrefix, "/")
		if !strings.HasPrefix(rawURI, prefix) {
			rawURI = prefix + rawURI
		}
	}

	res := s.engine.VerifyRequest(ctx, verifier.RequestInput{
		Method:        httpReq.GetMethod(),
		Host:          httpReq.GetHost(),
		RawRequestURI: rawURI,
		ContentType:   hdrs.Get("Content-Type"),
		Authorization: hdrs.Get("Authorization"),
		RawBody:       rawBody,
		Headers:       hdrs,
	}, route, s.policy.RejectDotSegments())

	if !res.Allowed {
		rem := ""
		corr := ""
		if res.Verdict != nil {
			corr = res.Verdict.CorrelationID
			if res.Verdict.RemediationHint != "" && res.Verdict.RemediationHint != verdict.RemediationNone {
				rem = string(res.Verdict.RemediationHint)
			}
		}
		return deniedResponse(res.Status, res.ErrorCode, res.ErrorMessage, rem, corr, res.RetryAfter), nil
	}

	overwrite := corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD
	outHeaders := []*corev3.HeaderValueOption{
		{Header: &corev3.HeaderValue{Key: "x-attest-verdict-tier", Value: string(res.Verdict.Tier)}, AppendAction: overwrite},
		{Header: &corev3.HeaderValue{Key: "x-attest-verdict-provider", Value: string(res.Verdict.Provider)}, AppendAction: overwrite},
		{Header: &corev3.HeaderValue{Key: "x-attest-verdict-enforced", Value: strconv.FormatBool(res.Verdict.Enforced)}, AppendAction: overwrite},
		{Header: &corev3.HeaderValue{Key: "x-attest-verdict-action", Value: string(res.Verdict.ActionHint)}, AppendAction: overwrite},
		{Header: &corev3.HeaderValue{Key: "x-attest-correlation-id", Value: res.Verdict.CorrelationID}, AppendAction: overwrite},
	}
	if len(res.Verdict.ReasonCodes) > 0 {
		outHeaders = append(outHeaders, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: "x-attest-verdict-reasons", Value: strings.Join(res.Verdict.ReasonCodes, ",")},
			AppendAction: overwrite,
		})
	}
	if res.VerdictToken != "" {
		outHeaders = append(outHeaders, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: "x-attest-verdict-token", Value: res.VerdictToken},
			AppendAction: overwrite,
		})
	}

	return &authv3.CheckResponse{
		Status: &status.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{
			OkResponse: &authv3.OkHttpResponse{
				Headers:         outHeaders,
				HeadersToRemove: verdictHeadersToStrip,
			},
		},
	}, nil
}

func deniedResponse(httpStatus int, code verdict.ErrorCode, msg, remediation, corrID string, retryAfter int) *authv3.CheckResponse {
	hdrs := []*corev3.HeaderValueOption{
		{Header: &corev3.HeaderValue{Key: "content-type", Value: "application/json"}},
		{Header: &corev3.HeaderValue{Key: "x-attest-error", Value: string(code)}},
	}
	if remediation != "" {
		hdrs = append(hdrs, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: "x-attest-remediation", Value: remediation}})
	}
	if corrID != "" {
		hdrs = append(hdrs, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: "x-attest-correlation-id", Value: corrID}})
	}
	if retryAfter > 0 {
		hdrs = append(hdrs, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: "retry-after", Value: strconv.Itoa(retryAfter)}})
	}
	bodyBytes, _ := json.Marshal(map[string]any{
		"error":            code,
		"message":          msg,
		"remediation_hint": remediation,
		"correlation_id":   corrID,
	})
	return &authv3.CheckResponse{
		Status: &status.Status{Code: int32(codes.PermissionDenied)},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{
			DeniedResponse: &authv3.DeniedHttpResponse{
				Status:  &typev3.HttpStatus{Code: typev3.StatusCode(httpStatus)},
				Headers: hdrs,
				Body:    string(bodyBytes),
			},
		},
	}
}
