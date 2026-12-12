//! Shared S3-compatible SigV4 client, ephemeral credential caching, and encrypted backup helpers.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit as AeadKeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use crate::config::resolve_credential_path;

type HmacSha256 = Hmac<Sha256>;

const ENCRYPTED_MAGIC: &[u8; 8] = b"OATHENC1";
const NONCE_LEN: usize = 12;

/// Shared configuration for an S3-compatible object storage or backup target.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default = "default_s3_region")]
    pub region: String,
    #[serde(default = "default_true", alias = "force_path_style")]
    pub force_path_style: bool,
    #[serde(default, alias = "access_key_file")]
    pub access_key_file: Option<PathBuf>,
    #[serde(default, alias = "secret_key_file")]
    pub secret_key_file: Option<PathBuf>,
    #[serde(default, alias = "credentials_url")]
    pub credentials_url: Option<String>,
    #[serde(default, alias = "token_file")]
    pub token_file: Option<PathBuf>,
    #[serde(default, alias = "encryption_key_file")]
    pub encryption_key_file: Option<PathBuf>,
    #[serde(default, alias = "retention_count")]
    pub retention_count: Option<usize>,
}

fn default_s3_region() -> String {
    "us-east-1".into()
}

fn default_true() -> bool {
    true
}

impl S3Config {
    /// Validates endpoint, bucket, and credential configuration.
    pub fn validate(&self) -> Result<()> {
        let parsed = url::Url::parse(self.endpoint.trim())
            .with_context(|| format!("invalid S3 endpoint {:?}", self.endpoint))?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "S3 endpoint must use http or https scheme"
        );
        ensure!(
            parsed.host_str().is_some_and(|h| !h.is_empty()),
            "S3 endpoint must include a host"
        );
        let bucket = self.bucket.trim();
        ensure!(
            !bucket.is_empty() && !bucket.contains('/') && !bucket.contains('?'),
            "S3 bucket must be a single non-empty path segment"
        );
        let has_static = self.access_key_file.is_some() && self.secret_key_file.is_some();
        let has_ephemeral = self
            .credentials_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
            && self.token_file.is_some();
        if let Some(ref url) = self.credentials_url
            && !url.trim().is_empty()
        {
            let parsed_creds = url::Url::parse(url.trim())
                .with_context(|| format!("invalid S3 credentials-url {url:?}"))?;
            ensure!(
                matches!(parsed_creds.scheme(), "http" | "https"),
                "S3 credentials-url must use http or https scheme"
            );
            ensure!(
                self.token_file.is_some(),
                "S3 credentials-url requires token-file"
            );
        }
        ensure!(
            has_static || has_ephemeral,
            "S3 config requires access-key-file + secret-key-file or credentials-url + token-file"
        );
        Ok(())
    }

    /// Resolves a relative object key against the configured prefix.
    pub fn resolve_key(&self, raw_key: &str) -> String {
        let trimmed_key = raw_key.trim_start_matches('/');
        let prefix = self.prefix.trim_matches('/');
        if prefix.is_empty() {
            trimmed_key.to_owned()
        } else if trimmed_key.is_empty() {
            prefix.to_owned()
        } else {
            format!("{prefix}/{trimmed_key}")
        }
    }
}

/// Parses an `s3://<bucket>/<key>` URL into `(bucket, key)`.
pub fn parse_s3_url(s3_url: &str) -> Result<(String, String)> {
    let rest = s3_url
        .strip_prefix("s3://")
        .ok_or_else(|| anyhow!("S3 URL must start with s3://"))?;
    let (bucket, key) = rest
        .split_once('/')
        .ok_or_else(|| anyhow!("S3 URL must have format s3://<bucket>/<key>"))?;
    ensure!(
        !bucket.is_empty() && !key.is_empty(),
        "invalid s3://<bucket>/<key> URL"
    );
    Ok((bucket.to_owned(), key.to_owned()))
}

/// Resolved SigV4 credentials with optional expiration timestamp (Unix seconds).
#[derive(Clone)]
pub struct ResolvedS3Credentials {
    pub access_key: Zeroizing<String>,
    pub secret_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
    pub expires_at: Option<u64>,
}

impl std::fmt::Debug for ResolvedS3Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedS3Credentials")
            .field("access_key", &"<redacted>")
            .field("has_session_token", &self.session_token.is_some())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl ResolvedS3Credentials {
    /// Returns remaining lifetime in seconds if ephemeral.
    pub fn remaining_ttl_secs(&self) -> Option<u64> {
        let exp = self.expires_at?;
        Some(exp.saturating_sub(unix_now()))
    }
}

#[derive(Debug, Deserialize)]
struct EphemeralCredsResponse {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    expiration: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Clone)]
struct CachedCreds {
    creds: ResolvedS3Credentials,
    refresh_at: u64,
}

enum CredentialSource {
    Static {
        access_key_file: PathBuf,
        secret_key_file: PathBuf,
    },
    Ephemeral {
        credentials_url: String,
        token_file: PathBuf,
        cache: Arc<RwLock<Option<CachedCreds>>>,
        refresh_lock: Arc<Mutex<()>>,
    },
}

/// Summary of an object returned by `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3ObjectSummary {
    pub key: String,
    pub size: u64,
    pub last_modified: Option<String>,
}

/// Shared S3-compatible SigV4 HTTP client with double-checked ephemeral credential caching.
#[derive(Clone)]
pub struct S3Client {
    config: S3Config,
    http: reqwest::Client,
    creds: Arc<CredentialSource>,
}

impl S3Client {
    /// Builds a validated S3 client using the provided configuration.
    pub fn new(config: S3Config) -> Result<Self> {
        Self::with_timeout(config, Duration::from_secs(120))
    }

    /// Builds a validated S3 client with a custom request timeout.
    pub fn with_timeout(config: S3Config, timeout: Duration) -> Result<Self> {
        config.validate()?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .context("building S3 HTTP client")?;
        let creds = if let (Some(url), Some(tok_file)) = (
            config
                .credentials_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            config.token_file.clone(),
        ) {
            CredentialSource::Ephemeral {
                credentials_url: url.to_owned(),
                token_file: tok_file,
                cache: Arc::new(RwLock::new(None)),
                refresh_lock: Arc::new(Mutex::new(())),
            }
        } else {
            let access_key_file = config
                .access_key_file
                .clone()
                .ok_or_else(|| anyhow!("missing S3 access-key-file"))?;
            let secret_key_file = config
                .secret_key_file
                .clone()
                .ok_or_else(|| anyhow!("missing S3 secret-key-file"))?;
            CredentialSource::Static {
                access_key_file,
                secret_key_file,
            }
        };
        Ok(Self {
            config,
            http,
            creds: Arc::new(creds),
        })
    }

    pub fn config(&self) -> &S3Config {
        &self.config
    }

    pub fn is_ephemeral(&self) -> bool {
        matches!(*self.creds, CredentialSource::Ephemeral { .. })
    }

    /// Returns cached or freshly minted S3 credentials using double-checked locking.
    pub async fn credentials(&self) -> Result<ResolvedS3Credentials> {
        match self.creds.as_ref() {
            CredentialSource::Static {
                access_key_file,
                secret_key_file,
            } => {
                let access_key = read_secret_async(access_key_file, "S3 access-key-file").await?;
                let secret_key = read_secret_async(secret_key_file, "S3 secret-key-file").await?;
                Ok(ResolvedS3Credentials {
                    access_key,
                    secret_key,
                    session_token: None,
                    expires_at: None,
                })
            }
            CredentialSource::Ephemeral {
                credentials_url,
                token_file,
                cache,
                refresh_lock,
            } => {
                let now = unix_now();
                if let Some(entry) = cache.read().await.as_ref()
                    && now < entry.refresh_at
                {
                    return Ok(entry.creds.clone());
                }
                let _guard = refresh_lock.lock().await;
                let now = unix_now();
                if let Some(entry) = cache.read().await.as_ref()
                    && now < entry.refresh_at
                {
                    return Ok(entry.creds.clone());
                }
                let entry = fetch_ephemeral_credentials(&self.http, credentials_url, token_file)
                    .await?;
                let creds = entry.creds.clone();
                *cache.write().await = Some(entry);
                Ok(creds)
            }
        }
    }

    /// Clears cached ephemeral credentials (e.g. after a `403` / `ExpiredToken` response).
    pub async fn invalidate_credentials(&self) {
        if let CredentialSource::Ephemeral { cache, .. } = self.creds.as_ref() {
            *cache.write().await = None;
        }
    }

    /// Resolves a key against `[prefix]` and uploads `body` with SigV4 `PUT`.
    pub async fn put_object(
        &self,
        raw_key: &str,
        body: Vec<u8>,
        content_type: &str,
    ) -> Result<String> {
        let key = self.config.resolve_key(raw_key);
        self.put_object_raw(&self.config.bucket, &key, body, content_type)
            .await?;
        Ok(key)
    }

    /// Uploads `body` to an explicit `(bucket, key)` without auto-prepending `prefix`.
    pub async fn put_object_raw(
        &self,
        bucket: &str,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
    ) -> Result<()> {
        let resp = self
            .send_signed_with_retry(
                reqwest::Method::PUT,
                bucket,
                Some(key),
                &[],
                body,
                Some(content_type),
            )
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 PUT {bucket}/{key} failed with HTTP {status}: {text}");
        }
        Ok(())
    }

    /// Downloads an object (auto-prepending `prefix`), returning `Ok(None)` on `404`.
    pub async fn get_object(&self, raw_key: &str) -> Result<Option<Vec<u8>>> {
        let key = self.config.resolve_key(raw_key);
        self.get_object_raw(&self.config.bucket, &key).await
    }

    /// Downloads an object from an explicit `(bucket, key)`, returning `Ok(None)` on `404`.
    pub async fn get_object_raw(&self, bucket: &str, key: &str) -> Result<Option<Vec<u8>>> {
        let resp = self
            .send_signed_with_retry(
                reqwest::Method::GET,
                bucket,
                Some(key),
                &[],
                Vec::new(),
                None,
            )
            .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 GET {bucket}/{key} failed with HTTP {status}: {text}");
        }
        let bytes = resp.bytes().await.context("reading S3 GET body")?;
        Ok(Some(bytes.to_vec()))
    }

    /// Checks whether an object exists (auto-prepending `prefix`).
    pub async fn head_object(&self, raw_key: &str) -> Result<bool> {
        let key = self.config.resolve_key(raw_key);
        let resp = self
            .send_signed_with_retry(
                reqwest::Method::HEAD,
                &self.config.bucket,
                Some(&key),
                &[],
                Vec::new(),
                None,
            )
            .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!(
                "S3 HEAD {}/{key} failed with HTTP {status}: {text}",
                self.config.bucket
            );
        }
        Ok(true)
    }

    /// Deletes an object (auto-prepending `prefix`); treats `404` as success.
    pub async fn delete_object(&self, raw_key: &str) -> Result<()> {
        let key = self.config.resolve_key(raw_key);
        self.delete_object_raw(&self.config.bucket, &key).await
    }

    /// Deletes an explicit `(bucket, key)`; treats `404` as success.
    pub async fn delete_object_raw(&self, bucket: &str, key: &str) -> Result<()> {
        let resp = self
            .send_signed_with_retry(
                reqwest::Method::DELETE,
                bucket,
                Some(key),
                &[],
                Vec::new(),
                None,
            )
            .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND || status.is_success() {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        bail!("S3 DELETE {bucket}/{key} failed with HTTP {status}: {text}");
    }

    /// Lists objects under `sub_prefix` (resolved against configured `prefix`) via `ListObjectsV2`.
    pub async fn list_objects(&self, sub_prefix: &str) -> Result<Vec<S3ObjectSummary>> {
        let full_prefix = self.config.resolve_key(sub_prefix);
        self.list_objects_raw(&self.config.bucket, &full_prefix)
            .await
    }

    /// Lists objects in `bucket` matching raw `prefix` via `ListObjectsV2`.
    pub async fn list_objects_raw(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<S3ObjectSummary>> {
        let mut results = Vec::new();
        let mut continuation: Option<String> = None;
        loop {
            let mut query: Vec<(&str, &str)> = vec![("list-type", "2")];
            if !prefix.is_empty() {
                query.push(("prefix", prefix));
            }
            if let Some(ref token) = continuation {
                query.push(("continuation-token", token.as_str()));
            }
            let resp = self
                .send_signed_with_retry(
                    reqwest::Method::GET,
                    bucket,
                    None,
                    &query,
                    Vec::new(),
                    None,
                )
                .await?;
            let status = resp.status();
            let xml = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                bail!("S3 ListObjectsV2 {bucket} failed with HTTP {status}: {xml}");
            }
            let (page, next_token) = parse_list_objects_v2_xml(&xml);
            results.extend(page);
            if next_token.is_none() {
                break;
            }
            continuation = next_token;
        }
        Ok(results)
    }

    /// Uploads a local file as a backup object (optionally AEAD-encrypted if `encryption_key_file` is set).
    pub async fn put_backup_file(&self, local_file: &Path, object_name: &str) -> Result<String> {
        let plaintext = tokio::fs::read(local_file)
            .await
            .with_context(|| format!("reading backup file {}", local_file.display()))?;
        self.put_backup_bytes(object_name, &plaintext).await
    }

    /// Uploads backup bytes (optionally AEAD-encrypted if `encryption_key_file` is set).
    pub async fn put_backup_bytes(&self, object_name: &str, plaintext: &[u8]) -> Result<String> {
        let key = self.config.resolve_key(object_name);
        let (payload, ct) = if let Some(ref key_path) = self.config.encryption_key_file {
            let enc_key = load_encryption_key_async(key_path).await?;
            (
                encrypt_backup_payload(&enc_key, &key, plaintext)?,
                "application/octet-stream",
            )
        } else {
            (plaintext.to_vec(), "application/octet-stream")
        };
        self.put_object_raw(&self.config.bucket, &key, payload, ct)
            .await?;
        Ok(key)
    }

    /// Downloads and optionally decrypts a backup object, returning `Ok(None)` if not found.
    pub async fn get_backup_bytes(&self, object_name: &str) -> Result<Option<Vec<u8>>> {
        let key = self.config.resolve_key(object_name);
        let Some(raw) = self.get_object_raw(&self.config.bucket, &key).await? else {
            return Ok(None);
        };
        if raw.starts_with(ENCRYPTED_MAGIC) {
            let key_path = self.config.encryption_key_file.as_ref().ok_or_else(|| {
                anyhow!("backup object {key} is encrypted but encryption-key-file is not configured")
            })?;
            let enc_key = load_encryption_key_async(key_path).await?;
            let plain = decrypt_backup_payload(&enc_key, &key, &raw)?;
            Ok(Some(plain))
        } else {
            Ok(Some(raw))
        }
    }

    /// Deletes the oldest objects under `sub_prefix` beyond `keep` (sorted descending by key).
    pub async fn prune_prefix(&self, sub_prefix: &str, keep: usize) -> Result<Vec<String>> {
        let mut items = self.list_objects(sub_prefix).await?;
        items.sort_by(|a, b| b.key.cmp(&a.key));
        let mut deleted = Vec::new();
        for item in items.into_iter().skip(keep) {
            self.delete_object_raw(&self.config.bucket, &item.key)
                .await?;
            deleted.push(item.key);
        }
        Ok(deleted)
    }

    async fn send_signed_with_retry(
        &self,
        method: reqwest::Method,
        bucket: &str,
        key: Option<&str>,
        query: &[(&str, &str)],
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<reqwest::Response> {
        let resp = self
            .send_signed_once(
                method.clone(),
                bucket,
                key,
                query,
                body.clone(),
                content_type,
            )
            .await?;
        if resp.status() == reqwest::StatusCode::FORBIDDEN && self.is_ephemeral() {
            tracing::warn!(
                bucket,
                key = key.unwrap_or(""),
                "S3 request returned 403 with ephemeral credentials; invalidating cache and retrying once"
            );
            self.invalidate_credentials().await;
            return self
                .send_signed_once(method, bucket, key, query, body, content_type)
                .await;
        }
        Ok(resp)
    }

    async fn send_signed_once(
        &self,
        method: reqwest::Method,
        bucket: &str,
        key: Option<&str>,
        query: &[(&str, &str)],
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<reqwest::Response> {
        let creds = self.credentials().await?;
        let signed = sign_request(
            &self.config.endpoint,
            &self.config.region,
            method.as_str(),
            bucket,
            key,
            query,
            &body,
            &creds,
            unix_now(),
        )?;
        let mut req = self
            .http
            .request(method, &signed.url)
            .header("x-amz-content-sha256", &signed.payload_hash)
            .header("x-amz-date", &signed.amz_date)
            .header("authorization", &signed.authorization);
        if let Some(ref st) = signed.session_token {
            req = req.header("x-amz-security-token", st);
        }
        if let Some(ct) = content_type {
            req = req.header("content-type", ct);
        }
        if !body.is_empty() {
            req = req.body(body);
        }
        req.send()
            .await
            .with_context(|| format!("sending signed S3 request to {}", signed.url))
    }
}

/// Signed request metadata produced by `sign_request`.
#[derive(Debug, Clone)]
pub struct SignedS3Request {
    pub url: String,
    pub canonical_uri: String,
    pub canonical_query: String,
    pub host_header: String,
    pub amz_date: String,
    pub payload_hash: String,
    pub authorization: String,
    pub session_token: Option<String>,
}

/// Builds a path-style SigV4 signed URL and headers without mutating or re-encoding the URI.
#[allow(clippy::too_many_arguments)]
pub fn sign_request(
    endpoint: &str,
    region: &str,
    method: &str,
    bucket: &str,
    key: Option<&str>,
    query: &[(&str, &str)],
    body: &[u8],
    creds: &ResolvedS3Credentials,
    now_secs: u64,
) -> Result<SignedS3Request> {
    let parsed = url::Url::parse(endpoint.trim().trim_end_matches('/'))
        .with_context(|| format!("parsing S3 endpoint {endpoint:?}"))?;
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| anyhow!("S3 endpoint missing host"))?;
    let host_header = match parsed.port() {
        Some(p) => format!("{host_raw}:{p}"),
        None => host_raw.to_owned(),
    };
    let origin = format!("{}://{host_header}", parsed.scheme());

    let mut segments: Vec<String> = parsed
        .path()
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(encode_s3_segment)
        .collect();
    segments.push(encode_s3_segment(bucket.trim()));
    if let Some(k) = key {
        let trimmed = k.trim_start_matches('/');
        if !trimmed.is_empty() {
            for seg in trimmed.split('/') {
                segments.push(encode_s3_segment(seg));
            }
        }
    }
    let canonical_uri = format!("/{}", segments.join("/"));

    let mut encoded_query: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (encode_s3_segment(k), encode_s3_segment(v)))
        .collect();
    encoded_query.sort();
    let canonical_query = encoded_query
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let url = if canonical_query.is_empty() {
        format!("{origin}{canonical_uri}")
    } else {
        format!("{origin}{canonical_uri}?{canonical_query}")
    };

    let (amz_date, date_stamp) = format_sigv4_timestamps(now_secs);
    let payload_hash = hex::encode(Sha256::digest(body));

    let mut canonical_headers = format!(
        "host:{host_header}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    );
    let mut signed_headers = "host;x-amz-content-sha256;x-amz-date".to_owned();
    let session_token = creds
        .session_token
        .as_ref()
        .map(|s| s.as_str().to_owned());
    if let Some(ref st) = session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{st}\n"));
        signed_headers.push_str(";x-amz-security-token");
    }

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", creds.secret_key.as_str()).as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key.as_str()
    );

    Ok(SignedS3Request {
        url,
        canonical_uri,
        canonical_query,
        host_header,
        amz_date,
        payload_hash,
        authorization,
        session_token,
    })
}

/// Percent-encodes a single URI path or query component per RFC 3986 / SigV4.
pub fn encode_s3_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Computes adaptive cache refresh timestamp given `now` and credential `expires_at`.
pub fn compute_refresh_at(now: u64, expires_at: u64) -> u64 {
    if expires_at <= now {
        return now;
    }
    let ttl = expires_at - now;
    let margin = (ttl / 4).min(60);
    expires_at.saturating_sub(margin).max(now.saturating_add(1))
}

async fn fetch_ephemeral_credentials(
    client: &reqwest::Client,
    credentials_url: &str,
    token_file: &Path,
) -> Result<CachedCreds> {
    let bearer = read_secret_async(token_file, "S3 token-file").await?;
    let resp = client
        .post(credentials_url)
        .bearer_auth(bearer.as_str())
        .json(&serde_json::json!({}))
        .send()
        .await
        .with_context(|| format!("requesting ephemeral S3 credentials from {credentials_url}"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        bail!("S3 credentials endpoint {credentials_url} returned HTTP {status}: {text}");
    }
    let parsed: EphemeralCredsResponse = resp
        .json()
        .await
        .context("decoding ephemeral S3 credentials JSON")?;
    ensure!(
        !parsed.access_key_id.trim().is_empty() && !parsed.secret_access_key.trim().is_empty(),
        "ephemeral S3 credentials response missing key material"
    );
    let now = unix_now();
    let expires_at = parsed
        .expires_at
        .or_else(|| parsed.ttl_secs.map(|t| now.saturating_add(t)))
        .or_else(|| {
            parsed
                .expiration
                .as_deref()
                .and_then(parse_iso8601_unix_secs)
        })
        .unwrap_or_else(|| now.saturating_add(300));
    let refresh_at = compute_refresh_at(now, expires_at);
    Ok(CachedCreds {
        creds: ResolvedS3Credentials {
            access_key: Zeroizing::new(parsed.access_key_id),
            secret_key: Zeroizing::new(parsed.secret_access_key),
            session_token: parsed
                .session_token
                .filter(|s| !s.trim().is_empty())
                .map(Zeroizing::new),
            expires_at: Some(expires_at),
        },
        refresh_at,
    })
}

async fn read_secret_async(path: &Path, label: &str) -> Result<Zeroizing<String>> {
    let resolved = resolve_credential_path(path);
    let raw = tokio::fs::read_to_string(&resolved)
        .await
        .with_context(|| format!("reading {label} {}", resolved.display()))?;
    let trimmed = raw.trim().to_owned();
    ensure!(
        !trimmed.is_empty(),
        "{label} {} is empty",
        resolved.display()
    );
    Ok(Zeroizing::new(trimmed))
}

async fn load_encryption_key_async(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let resolved = resolve_credential_path(path);
    let raw = tokio::fs::read(&resolved)
        .await
        .with_context(|| format!("reading S3 encryption-key-file {}", resolved.display()))?;
    parse_encryption_key(&raw)
}

/// Parses a 32-byte encryption key from raw bytes, 64-char hex, or base64.
pub fn parse_encryption_key(raw: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        return Ok(Zeroizing::new(out));
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.len() == 64
            && let Ok(bytes) = hex::decode(trimmed)
            && bytes.len() == 32
        {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            return Ok(Zeroizing::new(out));
        }
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
        ] {
            if let Ok(bytes) = engine.decode(trimmed)
                && bytes.len() == 32
            {
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes);
                return Ok(Zeroizing::new(out));
            }
        }
    }
    bail!("encryption-key-file must contain 32 raw bytes, 64 hex chars, or base64-encoded 32 bytes")
}

/// Encrypts backup bytes with AES-256-GCM binding `aad_key` as associated data.
pub fn encrypt_backup_payload(
    key: &[u8; 32],
    aad_key: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: aad_key.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("encrypting backup payload failed"))?;
    let mut out = Vec::with_capacity(ENCRYPTED_MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(ENCRYPTED_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts an `OATHENC1` AES-256-GCM backup payload binding `aad_key`.
pub fn decrypt_backup_payload(
    key: &[u8; 32],
    aad_key: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    ensure!(
        ciphertext.len() > ENCRYPTED_MAGIC.len() + NONCE_LEN
            && &ciphertext[..ENCRYPTED_MAGIC.len()] == ENCRYPTED_MAGIC,
        "invalid encrypted backup header"
    );
    let cipher = Aes256Gcm::new(key.into());
    let nonce_bytes: [u8; NONCE_LEN] = ciphertext
        [ENCRYPTED_MAGIC.len()..ENCRYPTED_MAGIC.len() + NONCE_LEN]
        .try_into()
        .map_err(|_| anyhow!("invalid nonce slice"))?;
    let nonce = Nonce::from(nonce_bytes);
    let body = &ciphertext[ENCRYPTED_MAGIC.len() + NONCE_LEN..];
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: body,
                aad: aad_key.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("decrypting backup payload failed (wrong key or tampered data)"))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).context("initializing HMAC-SHA256")?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_sigv4_timestamps(secs: u64) -> (String, String) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (amz_date, date_stamp)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Parses basic RFC 3339 UTC timestamps (`YYYY-MM-DDTHH:MM:SS(.fff)?Z`) into Unix seconds.
pub fn parse_iso8601_unix_secs(raw: &str) -> Option<u64> {
    let trimmed = raw.trim().strip_suffix('Z')?;
    let (date_part, time_part) = trimmed.split_once('T')?;
    let mut dp = date_part.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: u32 = dp.next()?.parse().ok()?;
    let day: u32 = dp.next()?.parse().ok()?;
    let time_core = time_part.split('.').next()?;
    let mut tp = time_core.split(':');
    let hour: u64 = tp.next()?.parse().ok()?;
    let min: u64 = tp.next()?.parse().ok()?;
    let sec: u64 = tp.next()?.parse().ok()?;
    let days = days_from_civil(year, month, day);
    if days < 0 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

fn parse_list_objects_v2_xml(xml: &str) -> (Vec<S3ObjectSummary>, Option<String>) {
    let mut items = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        let after = &rest[start + "<Contents>".len()..];
        let Some(end) = after.find("</Contents>") else {
            break;
        };
        let block = &after[..end];
        if let Some(key) = extract_xml_tag(block, "Key") {
            let size = extract_xml_tag(block, "Size")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let last_modified = extract_xml_tag(block, "LastModified");
            items.push(S3ObjectSummary {
                key: decode_xml_entities(&key),
                size,
                last_modified,
            });
        }
        rest = &after[end + "</Contents>".len()..];
    }
    let truncated = extract_xml_tag(xml, "IsTruncated")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let next_token = if truncated {
        extract_xml_tag(xml, "NextContinuationToken").map(|t| decode_xml_entities(&t))
    } else {
        None
    };
    (items, next_token)
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim().to_owned())
}

fn decode_xml_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_preserves_endpoint_base_path_and_encodes_special_chars_once() {
        let creds = ResolvedS3Credentials {
            access_key: Zeroizing::new("SILT_TEST_KEY".into()),
            secret_key: Zeroizing::new("secret-key-material".into()),
            session_token: Some(Zeroizing::new("sess-tok".into())),
            expires_at: Some(2_000_000_000),
        };
        let signed = sign_request(
            "https://silo.example.com:9443/s3",
            "us-east-1",
            "PUT",
            "backups",
            Some("gate/2026-12-12T03:00:00Z/my file #1?v=2+3.tar.zst"),
            &[],
            b"payload",
            &creds,
            1_765_508_400,
        )
        .unwrap();
        assert_eq!(
            signed.canonical_uri,
            "/s3/backups/gate/2026-12-12T03%3A00%3A00Z/my%20file%20%231%3Fv%3D2%2B3.tar.zst"
        );
        assert_eq!(
            signed.url,
            "https://silo.example.com:9443/s3/backups/gate/2026-12-12T03%3A00%3A00Z/my%20file%20%231%3Fv%3D2%2B3.tar.zst"
        );
        assert!(!signed.url.contains("%25"));
        assert!(signed.authorization.contains("x-amz-security-token"));
    }

    #[test]
    fn adaptive_refresh_handles_short_and_expired_ttls() {
        assert_eq!(compute_refresh_at(1000, 990), 1000);
        assert_eq!(compute_refresh_at(1000, 1000), 1000);
        assert_eq!(compute_refresh_at(1000, 1020), 1015);
        assert_eq!(compute_refresh_at(1000, 4600), 4540);
    }

    #[test]
    fn encrypted_backup_roundtrip_and_aad_binding() {
        let key = parse_encryption_key(
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let ct = encrypt_backup_payload(&key, "backups/gate-1.db", b"hello backup").unwrap();
        assert!(ct.starts_with(ENCRYPTED_MAGIC));
        let pt = decrypt_backup_payload(&key, "backups/gate-1.db", &ct).unwrap();
        assert_eq!(pt, b"hello backup");
        assert!(decrypt_backup_payload(&key, "backups/other.db", &ct).is_err());
    }

    #[test]
    fn list_objects_xml_parses_entries_and_truncation() {
        let xml = r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok&amp;1</NextContinuationToken><Contents><Key>a/b&amp;c.tar</Key><Size>42</Size><LastModified>2026-12-12T00:00:00Z</LastModified></Contents></ListBucketResult>"#;
        let (items, next) = parse_list_objects_v2_xml(xml);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].key, "a/b&c.tar");
        assert_eq!(items[0].size, 42);
        assert_eq!(next.as_deref(), Some("tok&1"));
    }

    #[test]
    fn config_validation_rejects_credentials_url_without_token_file() {
        let cfg = S3Config {
            endpoint: "https://silo.internal:9000".into(),
            bucket: "backups".into(),
            credentials_url: Some("https://silo.internal:9000/api/v1/auth/s3-credentials".into()),
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }
}
