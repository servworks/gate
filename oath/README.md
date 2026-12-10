# oath

Shared, zero-Kanidm, zero-database authentication and security crate for the Servworks ecosystem (`bank`, `cast`, `gate`, `silo`, `veco`, `warp`).

Every Servworks service remains 100% standalone-capable without a running `gate` server. Depending on `oath` gives each service the same audited implementation for standalone local auth and `gate`-federated auth.

## Usage in Sibling Services

```toml
[dependencies]
oath = { git = "https://github.com/servworks/gate.git", rev = "<commit>", features = ["http", "tls", "client"] }
```

## Feature Flags

- **Default (`flows`, `ssh`)**: `claims` (`https://jwt.servworks.dev/v1`), `token` (`HS512`, `ML-DSA-65`, legacy `HS256`, keygen, JWKS/revocation DTOs), `config` (`[auth.token]`, `[auth.proxy]`, `[tls]`), `golden` (§2.4 test vectors), `flows` (`cli-login`/`cli-exchange` + SSH challenge/verify).
- **`http`**: `[auth.proxy]` trusted-CIDR / Unix-socket / SHA-256 constant-time `X-Proxy-Secret` verification, duplicate-header rejection, `Authorization` (`Bearer` / `Basic` / `token`) parsers, and `X-Forwarded-For` IP resolution.
- **`tls`**: `rustls` `aws-lc-rs` hybrid PQ TLS 1.3 (`X25519MLKEM768`) provider installer and `TlsAcceptor` loader.
- **`client`**: parameterized `ClientApp` (`<APP>_{CONFIG,URL,TOKEN,SERVER}`), atomic `0600` symlink-preserving XDG config, loopback HTTP guard, hidden `termios` prompt, `redirect::Policy::none()` `ApiClient`, and `--web`/`--ssh` login helpers.
- **`full`**: enables all features.
