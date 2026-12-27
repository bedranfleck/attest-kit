## Summary

<!-- Briefly describe what this PR changes and why. -->

Fixes #(issue)

## Component(s) Affected

- [ ] `spec/` (wire protocol, OpenAPI, JSON Schemas, golden vectors)
- [ ] `verifier-go/pkg/` (core verifier library)
- [ ] `verifier-go/adapters/` (Redis / Postgres adapters)
- [ ] `verifier-go/cmd/attestkit/` (CLI, proxy, Envoy `ext_authz`)
- [ ] `sdks/ios/` (SwiftPM SDK)
- [ ] `sdks/android/` (Gradle Kotlin SDK)
- [ ] `deploy/` or `docs/`

## Checklist

- [ ] Added or updated unit tests covering happy paths and security edge cases
- [ ] Production Go build (`go test -race ./...`) passes with mock provider compiled out
- [ ] Mock Go build (`go test -race -tags attestkit_mock ./...`) passes and maintains >= 80.0% core coverage
- [ ] No infrastructure/cloud SDK bloat added to `verifier-go/go.mod`
- [ ] If wire format or canonical signing changed: updated `spec/` and verified Go, Swift, and Kotlin golden vectors
- [ ] Updated relevant docs / `CHANGELOG.md` (if user-facing)
