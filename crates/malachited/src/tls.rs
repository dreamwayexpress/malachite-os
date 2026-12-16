//! Native HTTPS / TLS termination (`tokio-rustls` + `rustls 0.23`) for Malachite OS.
//! - Auto-generates an EC P-256 self-signed cert in `<state_dir>/tls/` when enabled.
//! - Supports live hot-reload on custom PEM upload or cert regeneration.
//! - Peeks the first byte on `:8443`: TLS ClientHello (`0x16`) terminates over TLS with
//!   `PeerTls(true)`; plain HTTP on an HTTPS-enabled port receives a clean `307` redirect to `https://`.

use axum::{body::Body, extract::ConnectInfo, Router};
use hyper::body::Incoming;
use hyper::server::conn::http1::Builder;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use serde::Serialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

#[derive(Clone, Debug, Serialize)]
pub struct TlsStatusInfo {
    pub enabled: bool,
    pub cert_present: bool,
    pub fingerprint_sha256: Option<String>,
    pub subject: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub cert_path: String,
}

#[derive(Clone, Copy, Debug)]
pub struct PeerTls(pub bool);

#[derive(Clone)]
pub struct TlsManager {
    dir: PathBuf,
    acceptor: Arc<RwLock<Option<Arc<tokio_rustls::TlsAcceptor>>>>,
    cached_meta: Arc<RwLock<TlsCertMeta>>,
    enabled: Arc<AtomicBool>,
}

#[derive(Clone, Debug, Default)]
struct TlsCertMeta {
    cert_present: bool,
    fingerprint_sha256: Option<String>,
    subject: Option<String>,
    not_before: Option<String>,
    not_after: Option<String>,
}

impl TlsManager {
    #[allow(deprecated)]
    fn build_server_config(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<rustls::ServerConfig, rustls::Error> {
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(cfg)
    }

    pub fn new(state_dir: &Path, enabled: bool) -> Self {
        let dir = state_dir.join("tls");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let acceptor = if cert_path.exists() && key_path.exists() {
            Self::load_acceptor(&cert_path, &key_path)
        } else {
            None
        };
        let mgr = Self {
            dir,
            acceptor: Arc::new(RwLock::new(acceptor)),
            cached_meta: Arc::new(RwLock::new(TlsCertMeta::default())),
            enabled: Arc::new(AtomicBool::new(enabled)),
        };
        if enabled && mgr.acceptor.read().map(|g| g.is_none()).unwrap_or(true) {
            if let Err(e) = mgr.ensure_self_signed("malachite-gw") {
                tracing::warn!("Failed to auto-generate self-signed TLS cert: {}", e);
                mgr.enabled.store(false, Ordering::SeqCst);
            }
        } else {
            mgr.refresh_meta_cache();
        }
        mgr
    }

    fn cert_path(&self) -> PathBuf {
        self.dir.join("cert.pem")
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join("key.pem")
    }

    fn load_acceptor(cert_path: &Path, key_path: &Path) -> Option<Arc<tokio_rustls::TlsAcceptor>> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
            .ok()?
            .filter_map(|c| c.ok())
            .collect();
        if certs.is_empty() {
            return None;
        }
        let key = PrivateKeyDer::from_pem_file(key_path).ok()?;
        let cfg = Self::build_server_config(certs, key).ok()?;
        Some(Arc::new(tokio_rustls::TlsAcceptor::from(Arc::new(cfg))))
    }

    pub fn ensure_self_signed(&self, hostname: &str) -> Result<TlsStatusInfo, String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
        }

        let safe_host: String = hostname
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .take(64)
            .collect();
        let cn = if safe_host.is_empty() { "malachite-gw" } else { &safe_host };

        let cert_path = self.cert_path();
        let key_path = self.key_path();
        let san = format!(
            "subjectAltName=IP:192.168.1.1,IP:192.168.99.1,IP:127.0.0.1,DNS:{},DNS:malachite-gw,DNS:malachite.local",
            cn
        );

        let out = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "825",
                "-subj",
                &format!("/CN={cn}"),
                "-addext",
                &san,
                "-keyout",
            ])
            .arg(&key_path)
            .arg("-out")
            .arg(&cert_path)
            .output()
            .map_err(|e| format!("openssl req failed: {e}"))?;

        if !out.status.success() {
            return Err(format!(
                "openssl req failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
            let _ = std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o644));
        }

        let acc = Self::load_acceptor(&cert_path, &key_path)
            .ok_or_else(|| "Generated cert/key could not be loaded by rustls".to_string())?;
        if let Ok(mut g) = self.acceptor.write() {
            *g = Some(acc);
        }
        self.refresh_meta_cache();
        Ok(self.status())
    }

    pub fn install_custom_pem(&self, cert_pem: &str, key_pem: &str) -> Result<TlsStatusInfo, String> {
        const MAX: usize = 64 * 1024;
        if cert_pem.len() > MAX || key_pem.len() > MAX {
            return Err("Certificate and private key PEM must each be <= 64 KiB".into());
        }
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Invalid certificate PEM: {e}"))?;
        if certs.is_empty() {
            return Err("No certificates found in PEM".into());
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|e| format!("Invalid private key PEM: {e}"))?;

        let cfg = Self::build_server_config(certs, key)
            .map_err(|e| format!("Certificate/key mismatch or invalid key: {e}"))?;

        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let cert_path = self.cert_path();
        let key_path = self.key_path();
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
            let mut kf = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&key_path)
                .map_err(|e| e.to_string())?;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
            kf.write_all(key_pem.as_bytes()).map_err(|e| e.to_string())?;
        }
        #[cfg(not(unix))]
        std::fs::write(&key_path, key_pem.as_bytes()).map_err(|e| e.to_string())?;
        std::fs::write(&cert_path, cert_pem.as_bytes()).map_err(|e| e.to_string())?;

        let acc = Arc::new(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)));
        if let Ok(mut g) = self.acceptor.write() {
            *g = Some(acc);
        }
        self.refresh_meta_cache();
        Ok(self.status())
    }

    pub fn set_enabled(&self, enabled: bool, hostname: &str) -> Result<TlsStatusInfo, String> {
        if enabled {
            let has = self.acceptor.read().map(|g| g.is_some()).unwrap_or(false);
            if !has {
                self.ensure_self_signed(hostname)?;
            }
        }
        self.enabled.store(enabled, Ordering::SeqCst);
        Ok(self.status())
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub fn current_acceptor(&self) -> Option<Arc<tokio_rustls::TlsAcceptor>> {
        if self.is_enabled() {
            self.acceptor.read().ok().and_then(|g| g.clone())
        } else {
            None
        }
    }

    fn refresh_meta_cache(&self) {
        let cert_path = self.cert_path();
        let cert_present = cert_path.exists();
        let mut meta = TlsCertMeta {
            cert_present,
            ..Default::default()
        };

        if cert_present {
            if let Ok(out) = Command::new("openssl")
                .args(["x509", "-in"])
                .arg(&cert_path)
                .args(["-noout", "-fingerprint", "-sha256", "-subject", "-dates"])
                .output()
            {
                if out.status.success() {
                    let txt = String::from_utf8_lossy(&out.stdout);
                    for line in txt.lines() {
                        let trimmed = line.trim();
                        if let Some((_, val)) = trimmed.split_once("Fingerprint=") {
                            meta.fingerprint_sha256 = Some(val.trim().to_string());
                        } else if let Some(val) = trimmed.strip_prefix("subject=") {
                            meta.subject = Some(val.trim().to_string());
                        } else if let Some(val) = trimmed.strip_prefix("notBefore=") {
                            meta.not_before = Some(val.trim().to_string());
                        } else if let Some(val) = trimmed.strip_prefix("notAfter=") {
                            meta.not_after = Some(val.trim().to_string());
                        }
                    }
                }
            }
        }
        if let Ok(mut g) = self.cached_meta.write() {
            *g = meta;
        }
    }

    pub fn status(&self) -> TlsStatusInfo {
        let meta = self.cached_meta.read().map(|g| g.clone()).unwrap_or_default();
        TlsStatusInfo {
            enabled: self.is_enabled(),
            cert_present: meta.cert_present,
            fingerprint_sha256: meta.fingerprint_sha256,
            subject: meta.subject,
            not_before: meta.not_before,
            not_after: meta.not_after,
            cert_path: self.cert_path().display().to_string(),
        }
    }
}

pub async fn serve_with_optional_tls(
    listener: TcpListener,
    app: Router,
    tls: TlsManager,
) -> std::io::Result<()> {
    loop {
        let (tcp_stream, peer_addr) = listener.accept().await?;
        let app = app.clone();
        let tls = tls.clone();

        tokio::spawn(async move {
            if let Some(acceptor) = tls.current_acceptor() {
                let mut buf = [0u8; 1];
                let peeked = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    tcp_stream.peek(&mut buf),
                )
                .await;
                match peeked {
                    Ok(Ok(1)) if buf[0] == 0x16 => match acceptor.accept(tcp_stream).await {
                        Ok(tls_stream) => {
                            serve_io(TokioIo::new(tls_stream), app, peer_addr, true).await;
                        }
                        Err(e) => tracing::debug!("TLS handshake failed from {}: {}", peer_addr, e),
                    },
                    Ok(Ok(1)) => {
                        handle_plain_http_redirect(tcp_stream).await;
                    }
                    _ => {}
                }
            } else {
                serve_io(TokioIo::new(tcp_stream), app, peer_addr, false).await;
            }
        });
    }
}

async fn serve_io<I>(io: TokioIo<I>, app: Router, peer_addr: SocketAddr, is_tls: bool)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: hyper::Request<Incoming>| {
        let mut req = req.map(Body::new);
        req.extensions_mut().insert(ConnectInfo(peer_addr));
        req.extensions_mut().insert(PeerTls(is_tls));
        let app = app.clone();
        async move { app.oneshot(req).await }
    });
    let _ = Builder::new()
        .serve_connection(io, svc)
        .with_upgrades()
        .await;
}

async fn handle_plain_http_redirect(mut stream: TcpStream) {
    let mut buf = [0u8; 4096];
    let n = match tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let raw = String::from_utf8_lossy(&buf[..n]);
    let mut host = String::from("192.168.1.1:8443");
    let mut path = String::from("/");

    if let Some(first) = raw.lines().next() {
        let parts: Vec<&str> = first.split_whitespace().collect();
        if parts.len() >= 2 && parts[1].starts_with('/') && !parts[1].starts_with("//") {
            let clean: String = parts[1].chars().filter(|c| !c.is_control()).take(512).collect();
            if !clean.is_empty() {
                path = clean;
            }
        }
    }
    for line in raw.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let h: String = v
                    .trim()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
                    .take(128)
                    .collect();
                if !h.is_empty() {
                    host = h;
                }
                break;
            }
        }
    }

    let resp = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://{host}{path}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_custom_pem_rejects_garbage_and_oversize() {
        let dir = std::env::temp_dir().join(format!("mlc-tls-test-{}", uuid::Uuid::new_v4()));
        let mgr = TlsManager::new(&dir, false);
        assert!(mgr.install_custom_pem("not a cert", "not a key").is_err());
        let big = "x".repeat(65 * 1024);
        assert!(mgr.install_custom_pem(&big, &big).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
