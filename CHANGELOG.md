# Changelog

All notable changes to **AttestKit** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added
- **Wire Protocol & Spec (`spec/`):**
  - OpenAPI 3.1 contract, JSON Schemas (`TrustVerdict`, `Policy`, control-plane payloads), canonical request signing specification (`spec/canonical-signing.md`), and cross-language golden test vectors (`spec/vectors/canonical-signing.json`).
- **Core Go Verifier Library (`verifier-go/`):**
  - Lean zero-infrastructure-bloat core module (`github.com/bedranfleck/attest-kit/verifier-go`) with >80% statement coverage enforced in CI.
  - Apple App Attest verifier with embedded official Apple Root CAs, CBOR/X.509 validation, RFC 5652 CMS receipt verification & refresh worker, and 32-slot sliding assertion counter replay protection.
  - Android Hardware Key Attestation verifier (non-GMS & GrapheneOS `verifiedBootKey` allowlist support) with embedded official Google Hardware/RKP Root CAs and stale-while-revalidate revocation cache.
  - Android Play Integrity Standard verifier with cheap JWE pre-validation, Google API decoder, and explicit `UPSTREAM_FAIL_OPEN` policy gating.
  - Stateless HMAC challenge manager, Mode B `ES256` JWKS session manager, declarative YAML route policy engine (`shadow`/`enforce`, `allow_legacy`/`degrade`/`reject`, dot-segment rejection), and composable `net/http` middleware.
  - Compile-time isolated mock provider (`-tags attestkit_mock`).
- **Storage Adapters & Unified CLI (`verifier-go/adapters/`, `verifier-go/cmd/attestkit/`):**
  - Redis `SETNX` spent-nonce adapter and Postgres durable `DeviceKeyStore` adapter (atomic 32-bit sliding window + `FOR UPDATE SKIP LOCKED` receipt leases).
  - Unified `attestkit` binary supporting `serve` (HTTP + Envoy `ext_authz` v3 gRPC), `proxy`, `doctor`, `inspect`, `version`, and `mock-sign` (mock builds only), plus multi-arch distroless `Dockerfile` and `docker-compose.yml` quickstart.
- **Native Mobile SDKs (`sdks/ios/`, `sdks/android/`):**
  - iOS 15+ SwiftPM SDK (`AttestKitCore` with bundled `PrivacyInfo.xcprivacy`, `AttestKitURLSession` with single-retry `REATTEST_REQUIRED`, and `AttestKitTesting`), with Linux SwiftPM CI compatibility.
  - Android API 24+ Gradle multi-module Kotlin SDK (`:core`, `:key-attestation` with StrongBox→TEE fallback & Auto Backup exclusion, `:play-integrity` with `AndroidProviderRouter`, `:okhttp`, and `:testing`).
- **Deployment & Documentation (`deploy/`, `docs/`):**
  - Grafana dashboard JSON, Prometheus scrape config, hardened Envoy `ext_authz` config.
  - Guides covering Threat Model, Safe 3-Week Rollout Playbook, Envoy Hardening, Custom ROMs / GrapheneOS, App Store & Play Store Privacy Review, and Mode B JWKS Verification Recipes.
- **Open-Source Governance, CI & Releases (`.github/`):**
  - GitHub Actions CI covering Go (prod + mock + 80% coverage gate), Redis/Postgres adapters, CLI E2E smoke test, spec validation, Docker build, Android Gradle tests, and Linux SwiftPM tests.
  - Automated multi-arch release workflow (`.github/workflows/release.yml`) publishing production binaries, SHA-256 checksums, and `ghcr.io/bedranfleck/attest-kit` distroless images.
  - `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `CODEOWNERS`, issue/PR templates, Dependabot config, and `.editorconfig`.

[Unreleased]: https://github.com/bedranfleck/attest-kit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/bedranfleck/attest-kit/releases/tag/v0.1.0
