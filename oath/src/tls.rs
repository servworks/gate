use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, anyhow};
use tokio_rustls::TlsAcceptor;

pub fn install_pq_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub fn load_tls_acceptor(cert_file: &Path, key_file: &Path) -> Result<TlsAcceptor> {
    let resolved_cert = crate::config::resolve_credential_path(cert_file);
    let cert_bytes = std::fs::read(&resolved_cert)
        .with_context(|| format!("reading TLS cert {}", resolved_cert.display()))?;
    let mut cert_reader = std::io::BufReader::new(cert_bytes.as_slice());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parsing PEM certificate chain")?;

    let resolved_key = crate::config::resolve_credential_path(key_file);
    let key_bytes = std::fs::read(&resolved_key)
        .with_context(|| format!("reading TLS key {}", resolved_key.display()))?;
    let mut key_reader = std::io::BufReader::new(key_bytes.as_slice());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .context("parsing PEM private key")?
        .ok_or_else(|| anyhow!("no private key found in {}", resolved_key.display()))?;

    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("configuring rustls ServerConfig")?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}
