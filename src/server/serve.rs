use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
};

use anyhow::{Context, Result, anyhow};
use axum::{
    Router,
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use clap::{Args, ValueEnum};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as ConnBuilder,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tower_http::trace::TraceLayer;

use crate::server::{AppState, api, config::Config};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ServeMode {
    Monolithic,
    #[value(name = "check-config")]
    CheckConfig,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    #[arg(long, value_enum, default_value_t = ServeMode::Monolithic)]
    pub mode: ServeMode,
}

pub fn build_router(state: AppState) -> Router {
    let fallback_state = state.clone();
    api::control_router(state.clone())
        .fallback(kanidm_fallback)
        .with_state(fallback_state)
        .layer(TraceLayer::new_for_http())
}

async fn kanidm_fallback(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    if let Some(ref kanidm) = state.kanidm {
        state
            .metrics
            .kanidm_proxied_total
            .fetch_add(1, Ordering::Relaxed);
        return kanidm.proxy_request(req, peer.ip()).await;
    }
    (
        StatusCode::NOT_FOUND,
        "route not found (embedded kanidm is disabled)",
    )
        .into_response()
}

pub async fn run(config_path: Option<PathBuf>, args: ServeArgs) -> Result<()> {
    let path = config_path
        .or_else(|| std::env::var_os("GATE_SERVER_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("server.toml"));
    let cfg = Config::load(&path)?;

    if matches!(args.mode, ServeMode::CheckConfig) {
        let _ = cfg.load_token_verifier()?;
        let _ = cfg.load_proxy_auth()?;
        let _ = cfg.load_forward_auth_secret()?;
        println!("Configuration {} is valid", path.display());
        return Ok(());
    }

    let listen = cfg.listen;
    let tls_cfg = cfg.tls.clone();
    let state = AppState::initialize(cfg).await?;
    let router = build_router(state.clone());

    tracing::info!(
        addr = %listen,
        kanidm = state.kanidm.is_some(),
        "starting gate server"
    );

    let res = if let Some(tls) = tls_cfg {
        serve_tls(listen, &tls.cert_file, &tls.key_file, router).await
    } else {
        serve_plain(listen, router).await
    };

    if let Some(ref kanidm) = state.kanidm {
        kanidm.shutdown().await;
    }
    res
}

async fn serve_plain(addr: SocketAddr, router: Router) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding listener on {addr}"))?;
    let shutdown = prepare_shutdown_signal();
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .context("running HTTP server")
}

async fn serve_tls(
    addr: SocketAddr,
    cert_file: &Path,
    key_file: &Path,
    router: Router,
) -> Result<()> {
    let acceptor = load_tls_acceptor(cert_file, key_file)?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding TLS listener on {addr}"))?;
    let mut shutdown = std::pin::pin!(prepare_shutdown_signal());

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("received shutdown signal, stopping TLS listener");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = accepted?;
                let acceptor = acceptor.clone();
                let svc_router = router.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                        let mut app = svc_router.clone();
                        async move {
                            req.extensions_mut().insert(ConnectInfo(peer_addr));
                            let axum_req = req.map(axum::body::Body::new);
                            app.call(axum_req).await
                        }
                    });
                    let _ = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        }
    }
}

fn load_tls_acceptor(cert_file: &Path, key_file: &Path) -> Result<TlsAcceptor> {
    let cert_bytes = std::fs::read(cert_file)
        .with_context(|| format!("reading TLS cert {}", cert_file.display()))?;
    let mut cert_reader = std::io::BufReader::new(cert_bytes.as_slice());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parsing PEM certificate chain")?;

    let key_bytes = std::fs::read(key_file)
        .with_context(|| format!("reading TLS key {}", key_file.display()))?;
    let mut key_reader = std::io::BufReader::new(key_bytes.as_slice());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .context("parsing PEM private key")?
        .ok_or_else(|| anyhow!("no private key found in {}", key_file.display()))?;

    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("configuring rustls ServerConfig")?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn prepare_shutdown_signal() -> impl std::future::Future<Output = ()> + Send + 'static {
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(unix)]
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();

    async move {
        #[cfg(unix)]
        {
            let term = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let int = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    let _ = tokio::signal::ctrl_c().await;
                }
            };
            tokio::select! {
                _ = term => {},
                _ = int => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        tracing::info!("received shutdown signal, shutting down gate");
    }
}
