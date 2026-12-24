# AttestKit v1 — Normative Canonical Signing Specification

This document specifies the exact byte-level serialization and hashing rules for AttestKit v1 across Swift, Kotlin, Go, and any community verifier or SDK implementation.

## 1. General Encoding Rules

* **Character Encoding:** All canonical strings are encoded as **UTF-8** without a BOM.
* **Line Separator:** Single Unix line feed (`\n`, byte `0x0A`), with **no trailing newline**.
* **Base64url:** All base64url encodings on the wire use RFC 4648 Section 5 alphabet (`-`, `_`) **without `=` padding** (`BASE64URL_NOPAD`).
  * *iOS note:* `DCAppAttestService.generateKey()` returns **standard base64** (`+`, `/`, `=`). Clients MUST decode the raw 32-byte key ID and re-encode as `BASE64URL_NOPAD` for `X-Attest-Key-Id` and `/v1/attest`.
* **Forbidden Control Characters:** Every field entering a canonical string MUST be rejected if it contains `\r` (`0x0D`), `\n` (`0x0A`), or NUL (`0x00`).
* **Constant-Time Comparisons:** Verifiers MUST use constant-time equality checks for all digests, MACs, nonces, and hashes.

---

## 2. Phase 1: Attestation Challenge Binding (`/v1/attest`)

Given the server-issued `nonce` string (`NONCE_B64URL`, 43-char unpadded base64url representing 32 random bytes):

```text
attest_input = "attestkit-v1-attest\n" + NONCE_B64URL
attest_client_data_hash = SHA256(UTF8(attest_input))   # 32 raw bytes
```

Provider binding:
* **`ios_app_attest`**: Pass `attest_client_data_hash` (32 raw bytes) as `clientDataHash` to `DCAppAttestService.attestKey(_:clientDataHash:)`.
* **`android_key_attestation`**: Pass `attest_client_data_hash` (32 raw bytes) to `KeyGenParameterSpec.Builder.setAttestationChallenge(...)`.
* **`android_play_integrity`**: Pass `BASE64URL_NOPAD(attest_client_data_hash)` as `requestHash` to `StandardIntegrityTokenRequest.Builder.setRequestHash(...)`.
* **`mock`**: Sign `UTF8(attest_input)` or include `attest_client_data_hash` in mock attestation evidence.

---

## 3. Phase 2: Mode A Per-Request Canonical Signing Input

Both client and server construct the exact 12-line UTF-8 string (11 `\n` separators, no trailing `\n`):

```text
attestkit-v1\n
<METHOD>\n
<HOST>\n
<RAW_PATH_AND_QUERY>\n
<MEDIA_TYPE>\n
<BODY_SHA256_HEX>\n
<AUTH_HASH>\n
<CHALLENGE_ID>\n
<NONCE_B64URL>\n
<TIMESTAMP>\n
<PROVIDER>\n
<KEY_ID>
```

### Field Definitions

1. **`METHOD`**: Uppercase ASCII HTTP method (e.g., `POST`, `GET`, `DELETE`).
2. **`HOST`**: Normalized authority host in lowercase ASCII, stripping default ports (`:443` for HTTPS, `:80` for HTTP). Non-default ports MUST be preserved (e.g., `api.example.com:8443`).
3. **`RAW_PATH_AND_QUERY`**: Exact raw wire request-target starting with `/` and preserving percent-encoding and exact query string if present.
   * If query string is absent, omit `?`. If the client explicitly transmitted a trailing `?` with an empty query (e.g. `/v1/items?`), preserve it verbatim.
   * **Go:** Read `r.RequestURI` (or trusted proxy header `X-Original-URI` / `x-envoy-original-path` when `trust_proxy_headers: true`, plus per-route `path_prefix` restoration). NEVER reconstruct from `r.URL.Path`.
   * **Kotlin (OkHttp):** `url.encodedPath` + (`"?" + url.encodedQuery` if `encodedQuery != null`).
   * **Swift (URLSession):** `URLComponents(url:resolvingAgainstBaseURL:true)?.percentEncodedPath` + (`"?" + percentEncodedQuery` if non-nil). NEVER use `URL.path` (which percent-decodes `%2F` and `%20`).
   * **Policy Matching Security:** While signing uses the raw request-target, verifiers MUST reject requests containing dot-segments (`..`), empty segments (`//`), or encoded slashes (`%2f`/`%2F`) when `reject_dot_segments: true` (default) before matching route policies.
4. **`MEDIA_TYPE`**: Lowercase `Content-Type` header value with leading/trailing ASCII whitespace trimmed (e.g., `application/json; charset=utf-8`), or empty string `""` if header is absent.
5. **`BODY_SHA256_HEX`**: Lowercase hex SHA-256 digest of the **exact post-encoding wire body bytes** (`RAW_BODY_BYTES`).
   * For empty bodies, this is `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
   * Request body compression (`Content-Encoding: gzip`) MUST happen *before* signing on the client, and proxies MUST NOT transparently decompress before the verifier.
   * Payloads exceeding route `max_body_bytes` (default `262144` bytes / 256 KiB) MUST be rejected with HTTP `413` (`PAYLOAD_TOO_LARGE`) before buffering.
6. **`AUTH_HASH`**:
   * If `X-Attest-Auth-Bound: 1` (or route policy requires `bind_authorization: true`), `LOWER_HEX(SHA256(UTF8(Authorization)))` using the exact raw `Authorization` header value.
   * Otherwise empty string `""`.
   * If a route policy sets `bind_authorization: true` and `Authorization` is missing or `X-Attest-Auth-Bound` is not `1`, the verifier MUST reject with `INVALID`.
7. **`CHALLENGE_ID`**: Exact value of `X-Attest-Challenge-Id`.
8. **`NONCE_B64URL`**: The `nonce` string returned by `POST /v1/challenges` (verified via its SHA-256 hash embedded in the HMAC-signed `challenge_id`).
9. **`TIMESTAMP`**: Exact value of `X-Attest-Timestamp` header (base-10 Unix epoch seconds, or empty string `""` if omitted). Note: Freshness is enforced by the server-side challenge `exp`; client timestamp is advisory telemetry and MUST NOT cause hard clock-skew rejection.
10. **`PROVIDER`**: Exact value of `X-Attest-Provider` (e.g., `ios_app_attest`, `android_key_attestation`, `android_play_integrity`, `mock`).
11. **`KEY_ID`**: Exact value of `X-Attest-Key-Id` (`BASE64URL_NOPAD`), or empty string `""` for keyless providers (`android_play_integrity`).

### Digest & Provider Proof Binding

```text
request_hash = SHA256(UTF8(canonical_string))   # 32 raw bytes
```

* **`ios_app_attest`**: Pass `request_hash` (32 raw bytes) as `clientDataHash` to `DCAppAttestService.generateAssertion(_:clientDataHash:)`. Encode the returned CBOR assertion bytes as `BASE64URL_NOPAD` in `X-Attest-Proof`.
* **`android_key_attestation`**: Sign `UTF8(canonical_string)` with `Signature.getInstance("SHA256withECDSA")` using the attested P-256 key in `AndroidKeyStore` (the hardware performs SHA-256 internally over `UTF8(canonical_string)`, producing an ECDSA signature over `request_hash`). Encode the **strict ASN.1 DER** signature as `BASE64URL_NOPAD` in `X-Attest-Proof`.
* **`android_play_integrity`**: Pass `BASE64URL_NOPAD(request_hash)` (43-char string) as `requestHash` to `StandardIntegrityTokenProvider.request(...)`. Set `X-Attest-Proof` to the returned JWE token string verbatim.
* **`mock`**: Sign `UTF8(canonical_string)` with ECDSA P-256 SHA-256 (strict ASN.1 DER) and encode as `BASE64URL_NOPAD` in `X-Attest-Proof`.

---

## 4. Golden Test Vectors

Normative cross-language test vectors live in `spec/vectors/canonical-signing.json`. Every SDK and verifier implementation MUST pass all vectors in CI, including:
* Empty-body `GET` requests
* JSON `POST` requests with `Authorization` binding enabled and disabled
* Percent-encoded paths and queries (`%2F`, `%20`, `+`, duplicate query keys, trailing `?`, UTF-8 queries)
* Non-default ports vs stripped default ports (`:443` / `:80`)
* Attestation challenge domain separation (`attestkit-v1-attest\n<nonce>`)
