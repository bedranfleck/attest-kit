# Envoy `ext_authz` v3 Hardening Guide

When running `attestkit serve --envoy-grpc :9090` behind Envoy Proxy, misconfigured `ext_authz` filters can introduce **partial-body signing bypasses** or **verdict-header spoofing**. Use [deploy/envoy/envoy.yaml](../deploy/envoy/envoy.yaml) as your baseline.

## Mandatory Envoy Settings

1. **`pack_as_bytes: true` (Required):**
   Without `pack_as_bytes: true`, Envoy populates `http.body` as a UTF-8 string, corrupting non-UTF-8 payloads and causing SHA-256 mismatches. `attestkit` explicitly rejects `http.body` when `http.raw_body` is empty.
2. **`allow_partial_message: false` (Required):**
   Setting `allow_partial_message: true` allows an attacker to pad a JSON body past `max_request_bytes`, sign the truncated prefix, and append malicious trailing JSON fields that bypass verification. `attestkit` cross-checks `Content-Length > len(raw_body)` and hard-rejects with `413 PAYLOAD_TOO_LARGE`.
3. **Matching `max_request_bytes`:**
   Set Envoy's `with_request_body.max_request_bytes` equal to AttestKit's `defaults.max_body_bytes` (default `262144` / 256 KiB). Mode A is incompatible with multi-MB streaming uploads — sign a small presigned-URL request with Mode A, then upload directly to object storage.
4. **Strip Client `x-attest-verdict-*` Headers at the Edge:**
   Always configure `request_headers_to_remove` on the Envoy route config for every `x-attest-verdict-*` header so an attacker cannot spoof `X-Attest-Verdict-Tier: VERIFIED` if a route bypasses `ext_authz`.
5. **Verify Signed `X-Attest-Verdict-Token` in Sensitive Upstreams (Zero-Trust):**
   `attestkit` injects an ES256-signed, 60-second `X-Attest-Verdict-Token` (`typ: "attestkit-verdict+jwt"`) using `OVERWRITE_IF_EXISTS_OR_ADD`. High-value upstream services can verify this token against `/.well-known/jwks.json` so header spoofing is cryptographically impossible even if Envoy misroutes.
6. **Disable Transparent Decompression Ahead of `ext_authz`:**
   Client SDKs hash exact post-encoding wire bytes. If a proxy decompresses `Content-Encoding: gzip` before Envoy `ext_authz`, the body hash will not match.
