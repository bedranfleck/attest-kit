# Contributing to AttestKit

Thank you for your interest in contributing to **AttestKit**! Because AttestKit is a security-critical attestation framework spanning Go, Swift, and Kotlin, we value clean design, deterministic tests, and strict cryptographic invariants.

## Code of Conduct

This project adheres to the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code.

## Reporting Security Vulnerabilities

**Please do not report security vulnerabilities through public GitHub issues.**  
See [SECURITY.md](SECURITY.md) for private disclosure instructions.

---

## Repository Architecture & Engineering Invariants

Before opening a PR, please keep these core design rules in mind:

1. **Lean Core Go Module (`verifier-go/go.mod`):** Keep `verifier-go` free of heavy infrastructure SDKs (no gRPC, Redis, Postgres, or GCP client libraries in the core module). Storage and gateway adapters belong under `verifier-go/adapters/` or `verifier-go/cmd/attestkit/`.
2. **Compile-Time Mock Isolation:** The mock provider (`pkg/provider/mock`, `AttestKitTesting`, `:testing`) must **never** compile into default production builds or emit `environment: "production"`. Always verify both default (`go test -race ./...`) and mock (`go test -race -tags attestkit_mock ./...`) builds.
3. **Cross-Language Wire Parity:** Any change to canonical request signing or wire headers must update [spec/canonical-signing.md](spec/canonical-signing.md) and [spec/vectors/canonical-signing.json](spec/vectors/canonical-signing.json) and pass golden vector tests in Go, Swift, and Kotlin.
4. **No Privacy-Invasive Fingerprinting:** Keep signals ephemeral, hardware-verifiable, and security-scoped so host apps remain compliant with App Store and Play Store policies.
5. **Coverage Floor:** Core Go packages (`verifier-go/pkg/...`) enforce an **80.0%** statement coverage floor in CI. Add focused tests for new code paths and security edge cases.

---

## Local Development & Running Tests

### Prerequisites

- **Go 1.25+** (core library, adapters, CLI)
- **JDK 21 + Gradle 8.8+ + Android SDK (API 35)** (Android SDK modules)
- **Swift 5.10 / 6.0+** on macOS or Linux (`swift:6.0-jammy` Docker image works on Linux)
- **Docker** (optional, for quickstart compose stack and distroless image builds)

### Core Verifier Library (Go)

```bash
cd verifier-go

# Production build (mock compiled out)
go vet ./...
go test -race ./...

# Mock integration suite + coverage check (>= 80.0%)
go vet -tags attestkit_mock ./...
go test -race -tags attestkit_mock -coverprofile=coverage.out -coverpkg=./pkg/... ./pkg/...
go tool cover -func=coverage.out | tail -n 1
rm -f coverage.out
```

### Unified CLI & Storage Adapters (Go)

```bash
cd verifier-go/cmd/attestkit && go vet ./... && go test -race -cover ./...
cd verifier-go/adapters/redis && go vet ./... && go build ./...
cd verifier-go/adapters/postgres && go vet ./... && go build ./...
```

### Android SDK (Kotlin / Gradle)

```bash
cd sdks/android
gradle --no-daemon \
  :core:test \
  :okhttp:test \
  :play-integrity:testDebugUnitTest \
  :testing:compileKotlin \
  :key-attestation:assembleDebug \
  :play-integrity:assembleDebug
```

### iOS SDK (SwiftPM)

```bash
cd sdks/ios
swift test --parallel
```

On Linux, you can run the exact CI container locally:

```bash
docker run --rm -v "$(pwd):/work" -w /work/sdks/ios swift:6.0-jammy swift test --parallel
```

---

## Pull Request Process

1. **Open an issue first** for large features, wire protocol changes, or new provider integrations so we can align on design before implementation.
2. **Branch from `main`** using a descriptive branch name (e.g., `fix/apple-receipt-clock-skew`, `feat/envoy-header-strip`).
3. **Use Conventional Commits** for commit messages and PR titles (`feat:`, `fix:`, `test:`, `docs:`, `chore:`, `security:`).
4. **Keep PRs focused:** One logical change per PR, accompanied by unit/regression tests and documentation updates where applicable.
5. **Ensure CI passes** across all checks (Go core + 80% coverage gate, CLI smoke test, Redis/Postgres adapters, spec validation, Docker build, Android SDK, iOS/Swift SDK).

## License

By contributing to AttestKit, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
