# Safe 3-Week Production Rollout Playbook

Never turn on blocking mobile attestation blind on Day 1. Android OEM Keymaster bugs, older OS installs, and legacy app versions still in the field will lock out real users if you skip observation.

## Week 1 — Observe Only (`shadow` + `allow_legacy`)

Configure high-risk routes in `shadow` mode with `missing_headers: allow_legacy`:

```yaml
routes:
  - match: "POST /v1/transfers/{id}"
    enforcement: shadow
    missing_headers: allow_legacy
    mode: proof
    bind_authorization: true
    min_tier: VERIFIED
```

1. Import [deploy/grafana/attestkit-dashboard.json](../deploy/grafana/attestkit-dashboard.json) into Grafana and point Prometheus at `/metrics`.
2. Ship your mobile app update with `AttestKitCore` + `URLSession`/`OkHttp` interceptors.
3. Watch `attestkit_verifications_total` grouped by `provider`, `tier`, and `reason`:
   - Confirm legacy app versions emit `LEGACY_CLIENT_NO_ATTESTATION` without disruption.
   - Check Android StrongBox/TEE distributions and `OUTDATED_SECURITY_PATCH` rates.
   - Watch `attestkit_reattest_total` — a spike means your `DeviceKeyStore` is losing state (never back `DeviceKeyStore` with an evicting Redis cache; use Postgres!).

## Week 2 — Graduated Friction (`DEGRADED` → Step-Up Auth)

Once new mobile builds reach target adoption and shadow error rates are understood:

1. Switch `POST /v1/auth/login` and `POST /v1/transfers/{id}` to `enforcement: enforce` with `min_tier: DEGRADED`.
2. In your backend handler, inspect `X-Attest-Verdict-Tier` (or `httpmw.VerdictFromContext(ctx)`):
   - `VERIFIED` → proceed normally.
   - `DEGRADED` or `UPSTREAM_FAIL_OPEN` → trigger **step-up MFA, Passkey, or CAPTCHA** rather than hard-blocking.
   - `SUSPICIOUS` / `INVALID` → block (`403`) or queue for fraud review, and surface `X-Attest-Remediation` (`PLAY_GET_STRONG_INTEGRITY`, `PLAY_CLOSE_ACCESS_RISK`, etc.) to Android clients.

## Week 3 — Scale Reads with Stateless Mode B JWKS

Keep Mode A (`proof`) exclusively on high-risk mutations (login, signup, transfers, voucher redemption). For frequent reads (`/v1/feed`, `/v1/catalog`), switch to **Mode B (`session`)** and verify `X-Attest-Session` statelessly via `GET /.well-known/jwks.json` using the recipes in [docs/jwks-recipes.md](./jwks-recipes.md).

### Key Rotation (3-Phase ES256 JWKS)
1. Publish the new ES256 public key (`k2`) alongside `k1` in `/.well-known/jwks.json`.
2. Wait longer than your JWKS `Cache-Control: max-age=300` window, then switch the active signer to `k2`.
3. Retain `k1` in the public verification set for at least one full Mode B session TTL (default 15m, max 60m) before removing it.
