# AttestKit

[![CI](https://github.com/bedranfleck/attest-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/bedranfleck/attest-kit/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/bedranfleck/attest-kit/verifier-go.svg)](https://pkg.go.dev/github.com/bedranfleck/attest-kit/verifier-go)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Self-hosted mobile device attestation and anti-fraud verification for iOS & Android — without vendor lock-in.**

AttestKit unifies **Android Hardware Key Attestation** (zero Google Play Services required — including GrapheneOS `verifiedBootKey` allowlists), **iOS App Attest** (Secure Enclave + CMS receipt verification), and **Android Play Integrity Standard** behind a single wire protocol, a single normalized `TrustVerdict`, and a lean Go verifier library + unified sidecar binary.

## Why AttestKit?

- **No Firebase / SaaS per-MAU lock-in:** Self-hosted, Apache-2.0, store-agnostic (stateless HMAC challenges + Redis spent-nonce cache + durable Postgres key store).
- **Non-GMS Android & GrapheneOS first-class:** Verify real StrongBox/TEE hardware keys directly against Google's Hardware & RKP roots (with stale-while-revalidate revocation checking) — works on GrapheneOS, AOSP enterprise/POS fleets, and de-Googled devices.
- **Per-request cryptographic payload binding (Mode A) + Stateless ES256 sessions (Mode B):** Bind high-risk mutations to exact wire method, host, raw URI, `Content-Type`, raw body bytes, and optional `Authorization` hash; use stateless `ES256` JWKS sessions for high-throughput reads.
- **Graduated `TrustVerdict` + Day-1 Shadow Mode:** Never lock out legitimate users blind. Roll out with `enforcement: shadow` and `missing_headers: allow_legacy`, inspect Prometheus metrics, then trigger step-up MFA/CAPTCHA on `DEGRADED`.
- **Works with any backend stack:** Embed `verifier-go/pkg/verifier` directly in Go, drop `attestkit proxy` in front of Node/Python/Rails/PHP, or hook `attestkit serve --envoy-grpc` into Envoy `ext_authz` v3.

---

## Install

**Go core verifier library:**
```bash
go get github.com/bedranfleck/attest-kit/verifier-go@v0.1.0
```

**Sidecar / Proxy Docker image (multi-arch `linux/amd64` & `linux/arm64`):**
```bash
docker pull ghcr.io/bedranfleck/attest-kit:0.1.0
```

Prebuilt static binaries (`linux`, `darwin`, `windows`) and SHA-256 checksums are attached to every [GitHub Release](https://github.com/bedranfleck/attest-kit/releases).

## 5-Minute Quickstart (Mock Mode)

```bash
# 1. Start attestkit proxy + sample echo API + Prometheus
docker compose up --build -d

# 2. Request a stateless HMAC challenge, sign with mock provider, and hit a protected route
# (or build locally with mock support)
cd verifier-go/cmd/attestkit
go run -tags attestkit_mock . mock-sign \
  --base-url http://localhost:8080 \
  --method POST \
  --path "/v1/transfers/tx-42?currency=BRL" \
  --body '{"amount":1500}' \
  --send
```

Inspect live Prometheus metrics at `http://localhost:8080/metrics` and ES256 JWKS at `http://localhost:8080/.well-known/jwks.json`.

---

## Safe 3-Step Production Rollout

1. **Week 1 — Observe (`shadow` + `allow_legacy`):** Deploy with `enforcement: shadow` and `missing_headers: allow_legacy`. Watch `attestkit_verifications_total` by `provider`, `tier`, and `reason` to spot OEM quirks before enforcing.
2. **Week 2 — Step-Up on High-Risk Routes:** Switch login/transfers to `enforcement: enforce` with `min_tier: DEGRADED` (or `VERIFIED`), letting your app prompt MFA/CAPTCHA on `DEGRADED` or `UPSTREAM_FAIL_OPEN`.
3. **Week 3 — Scale with Mode B JWKS:** Verify `X-Attest-Session` statelessly at your API gateway or Node/Python/Go services using `/.well-known/jwks.json`.

---

## Mobile SDKs

- **iOS 15+ (SwiftPM — `sdks/ios`):** `AttestKitCore` (actor-based single-flight lifecycle, bundled `PrivacyInfo.xcprivacy`, hardened `AfterFirstUnlockThisDeviceOnly` Keychain + uninstall sentinel), `AttestKitURLSession`, and compile-time isolated `AttestKitTesting`.
- **Android API 24+ (Gradle Kotlin — `sdks/android`):** `:core` (pure Kotlin, zero API 26+ deps), `:key-attestation` (StrongBox auto-upgrade on API 28+ → TEE fallback cached per `Build.FINGERPRINT`, 2s `Mutex` serialization, Auto Backup exclusion rules), `:play-integrity` (Standard API + remediation dialogs + GrapheneOS-safe `AndroidProviderRouter`), `:okhttp` (safe replayable body snapshotting + single-retry `REATTEST_REQUIRED`), and `:testing`.

---

## Repository Layout

```text
attest-kit/
├── spec/                  # OpenAPI 3.1, JSON Schemas, canonical-signing.md, golden test vectors
├── verifier-go/           # Lean core Go library (pkg/) + embedded official Apple & Google roots
│   ├── adapters/redis/    # Redis SETNX SpentNonceStore
│   ├── adapters/postgres/ # Durable DeviceKeyStore + atomic 32-bit counter + receipt lease
│   └── cmd/attestkit/     # Unified CLI: serve (HTTP + Envoy ext_authz), proxy, doctor, inspect
├── sdks/
│   ├── ios/               # SwiftPM: AttestKitCore, AttestKitURLSession, AttestKitTesting
│   └── android/           # Gradle: core, key-attestation, play-integrity, okhttp, testing
├── deploy/                # Grafana dashboard JSON, Prometheus scrape config, hardened Envoy YAML
├── docs/                  # Threat model, rollout playbook, Envoy, GrapheneOS, store review, JWKS
└── docker-compose.yml     # Local 5-minute quickstart
```

## Documentation

- [Threat Model](docs/threat-model.md)
- [Safe 3-Week Rollout Playbook](docs/safe-rollout-playbook.md)
- [Envoy `ext_authz` v3 Hardening Guide](docs/envoy-ext-authz-hardening.md)
- [Custom ROMs (GrapheneOS) & Non-GMS Android](docs/custom-roms-grapheneos.md)
- [Privacy, App Store Review & Play Data Safety](docs/privacy-and-store-review.md)
- [Mode B Stateless JWKS Recipes (Node & Python)](docs/jwks-recipes.md)

## Community & Security

- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security Policy (Private Vulnerability Reporting)](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
