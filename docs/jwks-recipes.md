# Stateless Mode B JWKS Verification Recipes (Node & Python)

Mode B session tokens (`X-Attest-Session`) are standard `ES256` JWTs (`typ: "attestkit+jwt"`) verifiable completely statelessly against `GET /.well-known/jwks.json`.

## Node.js (Express / Fastify + `jose`)

```ts
import { createRemoteJWKSet, jwtVerify } from 'jose';

const JWKS = createRemoteJWKSet(new URL('https://attest.example.com/.well-known/jwks.json'));

export async function requireAttestSession(req, res, next) {
  const token = req.headers['x-attest-session'];
  if (!token) return res.status(401).json({ error: 'MISSING_PROOF' });
  try {
    const { payload } = await jwtVerify(token, JWKS, {
      algorithms: ['ES256'],
      typ: 'attestkit+jwt',
      issuer: 'https://attest.example.com',
      audience: 'https://api.example.com',
    });
    req.attestVerdict = { tier: payload.ak_tier, provider: payload.ak_provider, reasons: payload.ak_reasons ?? [] };
    return next();
  } catch {
    return res.status(401).json({ error: 'INVALID_PROOF' });
  }
}
```

## Python (FastAPI + `PyJWT`)

```python
import jwt
from fastapi import Header, HTTPException

jwks_client = jwt.PyJWKClient("https://attest.example.com/.well-known/jwks.json", cache_jwk_set=True, lifespan=300)

def require_attest_session(x_attest_session: str = Header(default="")):
    if not x_attest_session:
        raise HTTPException(status_code=401, detail="MISSING_PROOF")
    header = jwt.get_unverified_header(x_attest_session)
    if header.get("alg") != "ES256" or header.get("typ") != "attestkit+jwt":
        raise HTTPException(status_code=401, detail="INVALID_PROOF")
    signing_key = jwks_client.get_signing_key_from_jwt(x_attest_session)
    return jwt.decode(
        x_attest_session,
        signing_key.key,
        algorithms=["ES256"],
        issuer="https://attest.example.com",
        audience="https://api.example.com",
    )
```
