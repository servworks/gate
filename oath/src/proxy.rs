use std::net::{IpAddr, Ipv4Addr};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use http::{
    HeaderMap,
    header::{self, AsHeaderName},
};
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::LoadedProxyAuth;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleHeaderError {
    Duplicate,
    InvalidUtf8,
}

pub fn get_single_header<K: AsHeaderName>(
    headers: &HeaderMap,
    name: K,
) -> Result<Option<&str>, SingleHeaderError> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(SingleHeaderError::Duplicate);
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| SingleHeaderError::InvalidUtf8)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAuthError {
    DuplicateHeader,
    MalformedHeader,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyIdentity {
    pub sub: String,
    pub groups: Vec<String>,
    pub admin: bool,
}

fn ct_sha256_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    bool::from(ha.ct_eq(&hb))
}

pub fn extract_proxy_identity(
    cfg: &LoadedProxyAuth,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    is_unix_socket: bool,
) -> Result<Option<ProxyIdentity>, ProxyAuthError> {
    if cfg.trusted_nets.is_empty() && !cfg.trusted_unix_socket && cfg.proxy_secret.is_none() {
        return Ok(None);
    }

    let provided_secret = match get_single_header(headers, "x-proxy-secret") {
        Ok(v) => v,
        Err(SingleHeaderError::Duplicate) => return Err(ProxyAuthError::DuplicateHeader),
        Err(SingleHeaderError::InvalidUtf8) => return Err(ProxyAuthError::MalformedHeader),
    };
    let raw_user = match get_single_header(headers, cfg.header.as_str()) {
        Ok(v) => v,
        Err(SingleHeaderError::Duplicate) => return Err(ProxyAuthError::DuplicateHeader),
        Err(SingleHeaderError::InvalidUtf8) => return Err(ProxyAuthError::MalformedHeader),
    };
    let raw_groups = match get_single_header(headers, cfg.groups_header.as_str()) {
        Ok(v) => v,
        Err(SingleHeaderError::Duplicate) => return Err(ProxyAuthError::DuplicateHeader),
        Err(SingleHeaderError::InvalidUtf8) => return Err(ProxyAuthError::MalformedHeader),
    };

    let canonical_peer = peer_ip.map(|ip| ip.to_canonical());
    let ip_trusted =
        canonical_peer.is_some_and(|ip| cfg.trusted_nets.iter().any(|net| net.contains(&ip)));
    let unix_trusted = is_unix_socket && cfg.trusted_unix_socket;

    let secret_trusted = match cfg.proxy_secret.as_ref() {
        Some(expected) => {
            provided_secret.is_some_and(|p| ct_sha256_eq(p.as_bytes(), expected.as_bytes()))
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
        return Ok(None);
    }

    let Some(raw_user) = raw_user else {
        return Ok(None);
    };
    let user = raw_user.trim();
    if user.is_empty() || user.len() > 256 || user.bytes().any(|b| b.is_ascii_control()) {
        return Ok(None);
    }

    let groups: Vec<String> = raw_groups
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
    Ok(Some(ProxyIdentity {
        sub: user.to_owned(),
        groups,
        admin,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthScheme<'a> {
    Bearer(&'a str),
    Token(&'a str),
    Basic { user: String, pass: String },
}

pub fn parse_authorization_header(headers: &HeaderMap) -> Option<Result<AuthScheme<'_>, ()>> {
    let text = match get_single_header(headers, header::AUTHORIZATION) {
        Ok(Some(text)) => text,
        Ok(None) => return None,
        Err(_) => return Some(Err(())),
    };
    let mut parts = text.split_whitespace();
    let Some(scheme) = parts.next() else {
        return Some(Err(()));
    };
    let Some(value) = parts.next() else {
        return Some(Err(()));
    };
    if parts.next().is_some() || value.is_empty() {
        return Some(Err(()));
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(Ok(AuthScheme::Bearer(value)))
    } else if scheme.eq_ignore_ascii_case("token") {
        Some(Ok(AuthScheme::Token(value)))
    } else if scheme.eq_ignore_ascii_case("basic") {
        let Ok(decoded) = BASE64_STANDARD.decode(value) else {
            return Some(Err(()));
        };
        let Ok(creds) = String::from_utf8(decoded) else {
            return Some(Err(()));
        };
        let Some((user, pass)) = creds.split_once(':') else {
            return Some(Err(()));
        };
        Some(Ok(AuthScheme::Basic {
            user: user.to_owned(),
            pass: pass.to_owned(),
        }))
    } else {
        Some(Err(()))
    }
}

pub fn parse_bearer_header(headers: &HeaderMap) -> Option<Result<&str, ()>> {
    match parse_authorization_header(headers)? {
        Ok(AuthScheme::Bearer(tok)) => Some(Ok(tok)),
        _ => Some(Err(())),
    }
}

pub fn resolve_client_ip(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_nets: &[IpNet],
) -> IpAddr {
    let peer = peer_ip
        .map(|ip| ip.to_canonical())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    if !trusted_nets.iter().any(|net| net.contains(&peer)) {
        return peer;
    }
    if let Ok(Some(xff)) = get_single_header(headers, "x-forwarded-for") {
        for part in xff.rsplit(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                let canon = ip.to_canonical();
                if !trusted_nets.iter().any(|net| net.contains(&canon)) {
                    return canon;
                }
            }
        }
    }
    peer
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;
    use zeroize::Zeroizing;

    use super::*;
    use crate::config::parse_ip_or_cidr;

    fn loaded_proxy() -> LoadedProxyAuth {
        LoadedProxyAuth {
            trusted_nets: vec![parse_ip_or_cidr("127.0.0.1").unwrap()],
            trusted_unix_socket: false,
            proxy_secret: Some(Zeroizing::new("secret-123".into())),
            header: "X-Forwarded-Preferred-Username".into(),
            groups_header: "X-Forwarded-Groups".into(),
            admin_group: "servworks_admins".into(),
        }
    }

    #[test]
    fn proxy_accepts_ipv4_mapped_peer_and_rejects_duplicates() {
        let cfg = loaded_proxy();
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-proxy-secret", HeaderValue::from_static("secret-123"));
        hdrs.insert(
            "x-forwarded-preferred-username",
            HeaderValue::from_static("alice"),
        );
        hdrs.insert(
            "x-forwarded-groups",
            HeaderValue::from_static("devs, servworks_admins"),
        );

        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let id = extract_proxy_identity(&cfg, &hdrs, Some(mapped), false)
            .unwrap()
            .unwrap();
        assert_eq!(id.sub, "alice");
        assert!(id.admin);
        assert_eq!(id.groups, vec!["devs", "servworks_admins"]);

        hdrs.append(
            "x-forwarded-preferred-username",
            HeaderValue::from_static("mallory"),
        );
        assert_eq!(
            extract_proxy_identity(&cfg, &hdrs, Some(mapped), false),
            Err(ProxyAuthError::DuplicateHeader)
        );
    }

    #[test]
    fn authorization_parser_handles_bearer_basic_token_and_rejects_malformed() {
        let mut h = HeaderMap::new();
        assert!(parse_authorization_header(&h).is_none());

        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bEaReR abc"),
        );
        assert_eq!(
            parse_authorization_header(&h),
            Some(Ok(AuthScheme::Bearer("abc")))
        );

        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("token pat1"),
        );
        assert_eq!(
            parse_authorization_header(&h),
            Some(Ok(AuthScheme::Token("pat1")))
        );

        let basic = format!("Basic {}", BASE64_STANDARD.encode("alice:tok123"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&basic).unwrap(),
        );
        assert_eq!(
            parse_authorization_header(&h),
            Some(Ok(AuthScheme::Basic {
                user: "alice".into(),
                pass: "tok123".into(),
            }))
        );

        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer a b"),
        );
        assert_eq!(parse_authorization_header(&h), Some(Err(())));
    }
}
