# Security Policy

Security is the core purpose of **AttestKit**. We appreciate responsible disclosure of any vulnerability in our cryptographic verification, replay protection, wire protocol, or mobile SDKs.

## Supported Versions

AttestKit is currently in pre-1.0 active development (`main` branch). Security fixes are applied to `main` and cut as patch releases once tagged.

| Version | Supported |
| --- | --- |
| `main` (latest) | :white_check_mark: |
| Older commits / tags | :x: |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities privately using either method:

1. **Preferred — GitHub Private Vulnerability Reporting:**  
   Open a private advisory at `https://github.com/bedranfleck/attest-kit/security/advisories/new`.
2. **Email:**  
   Send details to [affbedran@gmail.com](mailto:affbedran@gmail.com) with `[SECURITY]` in the subject line.

Please include:
- Affected component (`verifier-go`, `cmd/attestkit`, `sdks/ios`, `sdks/android`, or `spec`)
- A clear description of the vulnerability and potential impact
- Minimal reproduction steps or a proof-of-concept test
- Any suggested mitigation or patch (optional)

## Response & Disclosure Timeline

- **Acknowledgment:** Within 3 business days
- **Initial Triage & Severity Assessment:** Within 7 business days
- **Coordinated Disclosure:** We aim to release a fix and publish a security advisory within 30–90 days depending on severity and whether upstream root CA or SDK coordination is required.

## Scope

### In Scope
- Bypass of iOS App Attest CBOR/X.509/CMS receipt validation or monotonic counter replay protection
- Bypass of Android Hardware Key Attestation ASN.1 parsing, certificate chain verification, or revocation checks
- Bypass of Android Play Integrity token validation, request hash binding, or `UPSTREAM_FAIL_OPEN` policy gating
- Canonical request signing smuggling (path normalization, dot segments, header spoofing, body truncation/substitution, `Authorization` binding bypass)
- Mode B `ES256` session JWT or `X-Attest-Verdict-Token` forgery, `alg`/`typ`/`kid` confusion, or JWKS injection
- Accidental inclusion of mock provider code in default (non-`attestkit_mock`) production builds
- Keychain/Keystore backup leakage or single-flight stampede/DoS flaws in mobile SDKs

### Out of Scope
- Attacks requiring physical compromise of Secure Enclave / StrongBox / TEE hardware
- Vulnerabilities that only exist when explicitly compiled with `-tags attestkit_mock`, `AttestKitTesting`, or `:testing`
- Misconfigurations explicitly warned against in [docs/threat-model.md](docs/threat-model.md) or [docs/envoy-ext-authz-hardening.md](docs/envoy-ext-authz-hardening.md) (e.g., failing to strip client-supplied `X-Attest-Verdict-*` headers at the edge)

For full architectural trust boundaries, see [docs/threat-model.md](docs/threat-model.md).
