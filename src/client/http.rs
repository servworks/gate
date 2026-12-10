use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::{Client, Method, Response, StatusCode, redirect};
use serde::Serialize;
use serde_json::Value;
use url::Url;

use crate::client::config::{ServerProfile, validate_server_url};

const MAX_JSON_BODY: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct ApiClient {
    pub base_url: Url,
    pub token: Option<String>,
    pub http: Client,
}

impl ApiClient {
    pub fn from_profile(profile: &ServerProfile) -> Result<Self> {
        validate_server_url(&profile.url, profile.insecure_http)?;
        let http = Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .context("building HTTP client")?;
        Ok(Self {
            base_url: profile.url.clone(),
            token: profile.resolved_token()?,
            http,
        })
    }

    pub fn endpoint(&self, path: &str) -> Result<Url> {
        let base = self.base_url.as_str().trim_end_matches('/');
        let rel = path.trim_start_matches('/');
        Url::parse(&format!("{base}/{rel}")).context("building endpoint URL")
    }

    pub async fn request_json<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<Value> {
        let url = self.endpoint(path)?;
        let mut req = self.http.request(method, url);
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.context("sending HTTP request")?;
        parse_json_response(resp).await
    }

    pub async fn get_json(&self, path: &str) -> Result<Value> {
        self.request_json::<Value>(Method::GET, path, None).await
    }

    pub async fn post_json<B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<Value> {
        self.request_json(Method::POST, path, Some(body)).await
    }

    pub async fn put_json<B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<Value> {
        self.request_json(Method::PUT, path, Some(body)).await
    }

    pub async fn delete(&self, path: &str) -> Result<()> {
        let url = self.endpoint(path)?;
        let mut req = self.http.delete(url);
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.context("sending DELETE request")?;
        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let text = read_bounded(resp, 64 * 1024).await.unwrap_or_default();
        bail!("server returned {status}: {text}")
    }
}

pub async fn parse_json_response(resp: Response) -> Result<Value> {
    let status = resp.status();
    let text = read_bounded(resp, MAX_JSON_BODY).await?;
    if status == StatusCode::NO_CONTENT || (status.is_success() && text.trim().is_empty()) {
        return Ok(Value::Null);
    }
    if !status.is_success() {
        bail!("server returned {status}: {text}");
    }
    serde_json::from_str(&text).with_context(|| format!("parsing JSON response: {text}"))
}

pub async fn read_bounded(mut resp: Response, limit: usize) -> Result<String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > limit {
            bail!("response body exceeded {limit} bytes");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn print_json(val: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}
