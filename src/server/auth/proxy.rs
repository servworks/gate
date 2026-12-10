use std::net::IpAddr;

use axum::http::HeaderMap;
use subtle::ConstantTimeEq;

use crate::server::config::LoadedProxyAuth;

#[derive(Debug, Clone)]
pub struct ProxyIdentity {
    pub sub: String,
    pub groups: Vec<String>,
    pub admin: bool,
}

pub fn authenticate_proxy(
    cfg: &LoadedProxyAuth,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    is_unix_socket: bool,
) -> Option<ProxyIdentity> {
    let ip_trusted = peer_ip.is_some_and(|ip| cfg.trusted_nets.iter().any(|net| net.contains(&ip)));
    let unix_trusted = is_unix_socket && cfg.trusted_unix_socket;

    let secret_trusted = match cfg.proxy_secret.as_ref() {
        Some(expected) => {
            let provided = headers
                .get("x-proxy-secret")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            provided.len() == expected.len()
                && bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
        }
        None => false,
    };

    let trusted = match (
        !cfg.trusted_nets.is_empty() || cfg.trusted_unix_socket,
        cfg.proxy_secret.is_some(),
    ) {
        (true, true) => (ip_trusted || unix_trusted) && secret_trusted,
        (true, false) => ip_trusted || unix_trusted,
        (false, true) => secret_trusted,
        (false, false) => false,
    };
    if !trusted {
        return None;
    }

    let raw_user = headers.get(&cfg.header)?.to_str().ok()?.trim();
    if raw_user.is_empty()
        || raw_user.len() > 256
        || raw_user.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }

    let groups: Vec<String> = headers
        .get(&cfg.groups_header)
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.len() <= 8192)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let admin = groups.iter().any(|g| g == &cfg.admin_group);
    Some(ProxyIdentity {
        sub: raw_user.to_owned(),
        groups,
        admin,
    })
}
