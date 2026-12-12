//! Dynamic PQ JWKS discovery and background key rotation for `TokenVerifier`.

use std::time::Duration;

use anyhow::{Context, Result, ensure};
use fips204::ml_dsa_65::PublicKey;
use reqwest::Client;

use crate::client::build_http_client;
use crate::token::{PqJwksDocument, TokenVerifier, mldsa65_kid, parse_mldsa65_pubkey_bytes};

/// Fetches a Servworks PQ JWKS document from `url`.
pub async fn fetch_pq_jwks(client: &Client, url: &str) -> Result<PqJwksDocument> {
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("fetching PQ JWKS from {url}"))?;
    let status = resp.status();
    ensure!(
        status.is_success(),
        "JWKS endpoint {url} returned HTTP {status}"
    );
    resp.json::<PqJwksDocument>()
        .await
        .with_context(|| format!("decoding PQ JWKS from {url}"))
}

/// Parses all ML-DSA-65 verification keys from a [`PqJwksDocument`].
pub fn extract_mldsa65_keys(doc: &PqJwksDocument) -> Result<Vec<(String, PublicKey)>> {
    let mut keys: Vec<(String, PublicKey)> = Vec::new();
    for entry in &doc.keys {
        if entry.alg.eq_ignore_ascii_case("ML-DSA-65") {
            let pk = parse_mldsa65_pubkey_bytes(entry.public_key.as_bytes())
                .with_context(|| format!("parsing ML-DSA-65 key {:?}", entry.kid))?;
            let kid = if entry.kid.trim().is_empty() {
                mldsa65_kid(&pk)
            } else {
                entry.kid.clone()
            };
            if !keys.iter().any(|(k, _)| k == &kid) {
                keys.push((kid, pk));
            }
        }
    }
    if let Some(ref raw_pk) = doc.mldsa65_public_key
        && !raw_pk.trim().is_empty()
    {
        let pk = parse_mldsa65_pubkey_bytes(raw_pk.as_bytes())
            .context("parsing primary mldsa65_public_key from JWKS")?;
        let kid = mldsa65_kid(&pk);
        if !keys.iter().any(|(k, _)| k == &kid) {
            keys.push((kid, pk));
        }
    }
    Ok(keys)
}

impl TokenVerifier {
    /// Fetches keys from `jwks_url` and atomically updates this verifier's dynamic keyset.
    pub async fn refresh_jwks(&self, client: &Client, jwks_url: &str) -> Result<usize> {
        let doc = fetch_pq_jwks(client, jwks_url).await?;
        let keys = extract_mldsa65_keys(&doc)?;
        let count = keys.len();
        ensure!(
            count > 0,
            "JWKS at {jwks_url} contained zero ML-DSA-65 keys"
        );
        self.set_jwks_keys(keys);
        Ok(count)
    }

    /// Spawns a background task that keeps dynamic ML-DSA-65 keys refreshed from `jwks_url`.
    ///
    /// Transient fetch errors retain the last known good keyset (stale-while-revalidate).
    pub fn spawn_jwks_refresher(
        &self,
        jwks_url: String,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let verifier = self.clone();
        let period = interval.max(Duration::from_secs(15));
        tokio::spawn(async move {
            let Ok(client) = build_http_client(Duration::from_secs(10)) else {
                return;
            };
            let _ = verifier.refresh_jwks(&client, &jwks_url).await;
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let _ = verifier.refresh_jwks(&client, &jwks_url).await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claims::ServworksClaims;
    use crate::token::{TokenAlg, generate_mldsa65_keypair_b64};

    #[test]
    fn multi_key_rotation_verifies_old_and_new_kid() {
        let (sk1_b64, pk1_b64) = generate_mldsa65_keypair_b64();
        let (sk2_b64, pk2_b64) = generate_mldsa65_keypair_b64();

        let sk1 = crate::token::parse_mldsa65_secret_bytes(sk1_b64.as_bytes()).unwrap();
        let sk2 = crate::token::parse_mldsa65_secret_bytes(sk2_b64.as_bytes()).unwrap();
        let pk1 = parse_mldsa65_pubkey_bytes(pk1_b64.as_bytes()).unwrap();
        let pk2 = parse_mldsa65_pubkey_bytes(pk2_b64.as_bytes()).unwrap();

        let signer1 =
            TokenVerifier::from_materials(None, Some(sk1), None, None, None, Some("silo".into()))
                .unwrap();
        let signer2 =
            TokenVerifier::from_materials(None, Some(sk2), None, None, None, Some("silo".into()))
                .unwrap();

        let (tok1, _, _) = signer1
            .issue(
                "alice".into(),
                Duration::from_secs(300),
                vec!["silo".into()],
                ServworksClaims::default(),
                Some(TokenAlg::MlDsa65),
            )
            .unwrap();
        let (tok2, _, _) = signer2
            .issue(
                "bob".into(),
                Duration::from_secs(300),
                vec!["silo".into()],
                ServworksClaims::default(),
                Some(TokenAlg::MlDsa65),
            )
            .unwrap();

        let doc = PqJwksDocument {
            issuer: None,
            algorithms: vec!["ML-DSA-65".into()],
            mldsa65_public_key: Some(pk2_b64),
            keys: vec![
                crate::token::PqJwkEntry {
                    kid: mldsa65_kid(&pk1),
                    alg: "ML-DSA-65".into(),
                    public_key: pk1_b64,
                },
                crate::token::PqJwkEntry {
                    kid: mldsa65_kid(&pk2),
                    alg: "ML-DSA-65".into(),
                    public_key: b64url_encode_pk(&pk2),
                },
            ],
        };
        let keys = extract_mldsa65_keys(&doc).unwrap();
        assert_eq!(keys.len(), 2);

        let verifier =
            TokenVerifier::from_materials(None, None, None, None, None, Some("silo".into()))
                .unwrap();
        verifier.set_jwks_keys(keys);

        assert_eq!(verifier.verify(&tok1).unwrap().sub, "alice");
        assert_eq!(verifier.verify(&tok2).unwrap().sub, "bob");
    }

    fn b64url_encode_pk(pk: &PublicKey) -> String {
        use base64::Engine as _;
        use fips204::traits::SerDes as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk.clone().into_bytes())
    }
}
