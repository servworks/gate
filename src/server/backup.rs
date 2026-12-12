//! Generic S3 SigV4 backup upload helper (works with `silo` or any S3-compatible store).

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, ensure};
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Generic S3 backup target configuration (`[backup.s3]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct S3BackupConfig {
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
}

impl S3BackupConfig {
    pub fn validate(&self) -> Result<()> {
        let parsed = url::Url::parse(self.endpoint.trim())
            .with_context(|| format!("invalid [backup.s3] endpoint {:?}", self.endpoint))?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "[backup.s3] endpoint must use http or https scheme"
        );
        ensure!(
            !self.bucket.trim().is_empty(),
            "[backup.s3] bucket must not be empty"
        );
        let has_static = self.access_key_file.is_some() && self.secret_key_file.is_some();
        let has_ephemeral = self.credentials_url.is_some() && self.token_file.is_some();
        ensure!(
            has_static || has_ephemeral,
            "[backup.s3] requires access-key-file + secret-key-file or credentials-url + token-file"
        );
        Ok(())
    }
}

fn encode_s3_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Parses an optional `s3://bucket/key` target override.
pub fn parse_s3_url(s3_url: &str) -> Result<(String, String)> {
    let rest = s3_url
        .strip_prefix("s3://")
        .ok_or_else(|| anyhow!("--s3-url must start with s3://"))?;
    let (bucket, key) = rest
        .split_once('/')
        .ok_or_else(|| anyhow!("--s3-url must have format s3://<bucket>/<key>"))?;
    ensure!(!bucket.is_empty() && !key.is_empty(), "invalid --s3-url");
    Ok((bucket.to_owned(), key.to_owned()))
}

fn default_s3_region() -> String {
    "us-east-1".into()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct EphemeralS3Creds {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    session_token: Option<String>,
}

/// Uploads a local backup file to a generic S3-compatible endpoint using SigV4 `PUT`.
pub async fn upload_backup_file(
    cfg: &S3BackupConfig,
    local_file: &Path,
    object_name: &str,
) -> Result<String> {
    let body = std::fs::read(local_file)
        .with_context(|| format!("reading backup file {}", local_file.display()))?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(120))
        .build()?;

    let (access_key, secret_key, session_token) = resolve_s3_credentials(&client, cfg).await?;
    let key = if cfg.prefix.trim().is_empty() {
        object_name.trim_start_matches('/').to_owned()
    } else {
        format!(
            "{}/{}",
            cfg.prefix.trim_matches('/'),
            object_name.trim_start_matches('/')
        )
    };

    let endpoint = cfg.endpoint.trim_end_matches('/');
    let parsed_ep = url::Url::parse(endpoint).context("parsing S3 backup endpoint")?;
    let host = match parsed_ep.port() {
        Some(p) => format!("{}:{p}", parsed_ep.host_str().unwrap_or("")),
        None => parsed_ep.host_str().unwrap_or("").to_owned(),
    };
    let encoded_key = encode_s3_path(&key);
    let encoded_bucket = encode_s3_path(&cfg.bucket);
    let canonical_uri = if cfg.force_path_style {
        format!("/{encoded_bucket}/{encoded_key}")
    } else {
        format!("/{encoded_key}")
    };
    let target_url = if cfg.force_path_style {
        format!("{endpoint}/{encoded_bucket}/{encoded_key}")
    } else {
        format!(
            "{}://{}.{host}/{encoded_key}",
            parsed_ep.scheme(),
            cfg.bucket
        )
    };
    let signed_host = if cfg.force_path_style {
        host
    } else {
        format!("{}.{host}", cfg.bucket)
    };

    let (amz_date, date_stamp) = utc_sigv4_timestamps();
    let payload_hash = hex::encode(Sha256::digest(&body));

    let mut canonical_headers =
        format!("host:{signed_host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let mut signed_headers = "host;x-amz-content-sha256;x-amz-date".to_owned();
    if let Some(ref st) = session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{st}\n"));
        signed_headers.push_str(";x-amz-security-token");
    }

    let canonical_request =
        format!("PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, cfg.region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);
    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let mut req = client
        .put(&target_url)
        .header("host", &signed_host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("authorization", auth_header)
        .body(body);
    if let Some(ref st) = session_token {
        req = req.header("x-amz-security-token", st);
    }

    let resp = req
        .send()
        .await
        .context("uploading backup to S3 endpoint")?;
    ensure!(
        resp.status().is_success(),
        "S3 backup PUT {target_url} failed with HTTP {}",
        resp.status()
    );
    Ok(target_url)
}

async fn resolve_s3_credentials(
    client: &reqwest::Client,
    cfg: &S3BackupConfig,
) -> Result<(String, String, Option<String>)> {
    if let (Some(ak), Some(sk)) = (
        cfg.access_key_file.as_deref(),
        cfg.secret_key_file.as_deref(),
    ) {
        let a = oath::config::load_secret_file(ak, "s3 access-key-file")?;
        let s = oath::config::load_secret_file(sk, "s3 secret-key-file")?;
        return Ok((a.to_string(), s.to_string(), None));
    }
    if let (Some(url), Some(tok_path)) = (cfg.credentials_url.as_deref(), cfg.token_file.as_deref())
    {
        let tok = oath::config::load_secret_file(tok_path, "s3 token-file")?;
        let resp = client
            .post(url)
            .bearer_auth(tok.as_str())
            .json(&serde_json::json!({}))
            .send()
            .await
            .with_context(|| format!("requesting ephemeral S3 credentials from {url}"))?;
        ensure!(
            resp.status().is_success(),
            "S3 credentials endpoint {url} returned HTTP {}",
            resp.status()
        );
        let creds: EphemeralS3Creds = resp.json().await?;
        return Ok((
            creds.access_key_id,
            creds.secret_access_key,
            creds.session_token,
        ));
    }
    Err(anyhow!(
        "[backup.s3] requires either access-key-file + secret-key-file or credentials-url + token-file"
    ))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn utc_sigv4_timestamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let (y, m, d) = civil_from_days(days);
    let date = format!("{y:04}{m:02}{d:02}");
    let amz = format!("{date}T{hh:02}{mm:02}{ss:02}Z");
    (amz, date)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}
