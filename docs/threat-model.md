# AttestKit Threat Model

AttestKit treats mobile hardware attestation as a **high-friction cryptographic risk signal**, never as a standalone replacement for user authentication, authorization, rate limiting, or behavioral fraud detection.

## What AttestKit Blocks & Mitigates

| Threat | Mechanism | Protocol Guarantee |
|---|---|---|
| Automated API scraping & credential stuffing | Mode A (`proof`) & Mode B (`session`) | Headless scripts cannot forge Secure Enclave, StrongBox/TEE, or Play Integrity hardware chains. Mode A requires hardware proof per call; Mode B caps session refresh rates per `key_id`. |
| Repackaged / tampered app binaries | App-identity checks | Verified via `rpIdHash` (iOS), `PLAY_RECOGNIZED` + matching `packageName` + signing cert digest + `min_version_code` (Play Integrity), and `attestationApplicationId` tag 709 on API 26+ (Android Key Attestation). |
| Laptop-generated imported Android keys | `teeEnforced.origin == GENERATED (0)` | Hard-rejects `IMPORTED`, `DERIVED`, `SECURELY_IMPORTED`, and `UNKNOWN` origins so attackers cannot import off-device private keys into KeyStore. |
| Leaked OEM Android keyboxes | Retroactive `cert_serials` revocation | Non-root cert serials (lowercase hex without leading zeros) are persisted in `DeviceKeyStore` and re-checked against Google's SWR revocation cache on every Mode A call and `/v1/sessions` refresh. |
| Jailbroken iOS attestation farms & receipt swaps | PKCS#7/CMS receipt binding | Verifies `attStmt.receipt` CMS signature against `Apple Root CA - G3`, binds field `2` (App ID), field `3` (leaf public key), and field `17` (environment), and refreshes 30-day key-churn metrics via `ReceiptWorker`. |
| Replay, MITM payload tampering, cross-host & bearer-token swap | Mode A canonical signing | Binds `METHOD`, `HOST`, raw `PATH_AND_QUERY`, `Content-Type`, exact `SHA256(RAW_BODY_BYTES)`, optional `SHA256(Authorization)`, stateless single-use HMAC `challenge_id`, and iOS 32-slot sliding counter window. |
| Challenge-flood DoS | Stateless HMAC challenges | `POST /v1/challenges` performs **zero** database writes; only redemption writes `SETNX spent:<id>` to Redis. |
| Play Integrity quota-drain → forced fail-open | JWE pre-validation + distinct tier | Cheap JWE syntax validation + rate limits run before Google RPCs. Upstream outages emit `UPSTREAM_FAIL_OPEN` (never silently satisfying `DEGRADED`). |
| Cross-provider downgrade | Per-route `allowed_providers` | Prevents attackers from switching from Play Integrity to another provider on routes requiring Play's App Access Risk / licensing checks. |
| Mock provider leakage in production | Build-tag isolation | Server `pkg/provider/mock` is compiled out unless built with `-tags attestkit_mock`; client mocks live in isolated `AttestKitTesting` / `:testing` targets. |

## Explicit Known Limits (Non-Goals)

1. **Clean-Device Oracle / Relay Attacks:** A determined attacker with Frida on a rooted device can relay challenges over the network to a stock, locked phone ("oracle") and splice the genuine attestation or signature back into the rooted process. Combine AttestKit with velocity limits, behavioral signals, and step-up MFA/passkeys.
2. **Mode B Bearer Token Sharing:** Mode B ES256 session JWTs are stateless bearer tokens valid for 5–60 minutes (default 15m). While `/v1/sessions` is rate-limited per `key_id`, a single device can share a minted JWT with scrapers until it expires. Use **Mode A** for high-value mutations and pair **Mode B** with per-`sub` gateway rate limits.
3. **Android API 24–25 (Keymaster 2) App Identity:** `attestationApplicationId` (tag 709) was introduced in Keymaster 3 (API 26). On API 24–25, `android_key_attestation` proves hardware boot integrity but cannot prove app identity, so AttestKit caps those devices at `DEGRADED` (`MISSING_ATTESTATION_APP_ID`). Route API 24–25 devices to Play Integrity when GMS is present.
