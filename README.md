# gate

Standalone, single-binary identity provider, post-quantum JWS authority, and reverse-proxy forward-auth gateway for the Servworks ecosystem (`bank`, `cast`, `silo`, `veco`, `warp`).

## Highlights

- **Embedded Kanidm (`kanidmd_core`):** WebAuthn passkeys, OAuth2/OIDC, LDAP/LDAPS, users/groups, POSIX/SSH attributes, and `kanidm-unixd` PAM/NSS compatibility in-process with zero OpenSSL.
- **Master Post-Quantum JWS Authority:** pure-Rust `ML-DSA-65` (`fips204`) + `HS512` minting for `https://jwt.servworks.dev/v1`, publishing verify-only public keys at `/.well-known/servworks-pq-jwks.json`.
- **Group → Servworks Claims Policies:** maps Kanidm groups to OR-merged `bank`, `cast`, `silo`, `veco`, `warp`, and `gate` permission claims.
- **Built-in Forward-Auth:** `GET /api/v1/auth/forward` validates Kanidm sessions or PQ JWS tokens and injects `X-Forwarded-Preferred-Username`, `X-Forwarded-Groups`, and `X-Proxy-Secret` for Caddy/Nginx/Traefik.
- **Global Revocation & Unified SSH Login:** central `jti` ledger, `/api/v1/revocations` denylist feed, optional revocation webhooks, and `servworks-login:gate` SSHSIG auth.

## Quick Start

```bash
gate admin token keygen --alg mldsa65 --out mldsa65.key
cp config/server.example.toml server.toml
gate serve --mode check-config -f server.toml
gate serve -f server.toml
```

## Development

```bash
nix develop --command oslo make verify
nix flake check
```
