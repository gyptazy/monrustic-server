//! Shared TCP/TLS connection handling for protocol checks (SMTP, IMAP, POP3,
//! SSH, databases, SSL certificate).

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

use super::{CheckContext, ParamSpec, Status};

/// Any bidirectional byte stream (plain TCP or TLS).
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The crypto provider used for TLS checks. `ring` is deprecated in rustls
/// only because it lacks post-quantum key exchange, which is irrelevant for
/// monitoring.
#[allow(deprecated)]
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Verifier that delegates to the WebPKI verifier but only *records* the
/// outcome, so expired or untrusted certificates can still be inspected.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    error: Mutex<Option<String>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Err(e) = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
            *self.error.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.to_string());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Facts about an established TLS session.
#[derive(Debug, Clone)]
pub struct TlsInfo {
    pub version: String,
    /// WebPKI verification error (untrusted chain, name mismatch, expiry, …).
    pub verify_error: Option<String>,
    /// DER of the server's end-entity certificate.
    pub cert_der: Option<Vec<u8>>,
}

impl TlsInfo {
    pub fn days_left(&self) -> Option<f64> {
        let der = self.cert_der.as_ref()?;
        let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
        let not_after = cert.validity().not_after.timestamp();
        Some((not_after - chrono::Utc::now().timestamp()) as f64 / 86400.0)
    }

    /// Short human readable summary, e.g. "TLSv1_3, cert valid 63d".
    pub fn summary(&self) -> String {
        let mut s = self.version.clone();
        if let Some(d) = self.days_left() {
            s.push_str(&format!(", cert valid {d:.0}d"));
        }
        s
    }
}

pub fn server_name(name: &str) -> Result<ServerName<'static>, String> {
    let name = super::clean_address(name);
    match name.parse::<IpAddr>() {
        Ok(ip) => Ok(ServerName::IpAddress(ip.into())),
        Err(_) => ServerName::try_from(name.to_string()).map_err(|e| format!("invalid server name '{name}': {e}")),
    }
}

/// Performs a TLS handshake over `stream`, recording (not enforcing) certificate validation.
pub async fn tls_handshake(
    stream: Box<dyn Io>,
    sni: &str,
    timeout: Duration,
) -> Result<(tokio_rustls::client::TlsStream<Box<dyn Io>>, TlsInfo), String> {
    let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), crypto_provider())
        .build()
        .map_err(|e| format!("building verifier: {e}"))?;
    let verifier = Arc::new(RecordingVerifier { inner, error: Mutex::new(None) });
    let config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS setup: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let tls = match tokio::time::timeout(timeout, connector.connect(server_name(sni)?, stream)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(format!("TLS handshake failed: {e}")),
        Err(_) => return Err("TLS handshake timed out".into()),
    };
    let session = tls.get_ref().1;
    let info = TlsInfo {
        version: session.protocol_version().map(|v| format!("{v:?}")).unwrap_or_else(|| "TLS".into()),
        verify_error: verifier.error.lock().unwrap_or_else(|e| e.into_inner()).take(),
        cert_der: session.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec()),
    };
    Ok((tls, info))
}

pub async fn tcp_connect(ip: IpAddr, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let target = SocketAddr::new(ip, port);
    match tokio::time::timeout(timeout, TcpStream::connect(target)).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(format!("cannot connect to {target}: {e}")),
        Err(_) => Err(format!("connection to {target} timed out")),
    }
}

/// A buffered connection supporting line based protocols and STARTTLS upgrades.
pub struct Conn {
    io: BufReader<Box<dyn Io>>,
    timeout: Duration,
    pub tls: Option<TlsInfo>,
}

impl Conn {
    pub async fn connect(ip: IpAddr, port: u16, timeout: Duration) -> Result<Self, String> {
        let tcp = tcp_connect(ip, port, timeout).await?;
        Ok(Self { io: BufReader::new(Box::new(tcp)), timeout, tls: None })
    }

    /// Connects and immediately negotiates TLS (implicit TLS such as SMTPS/IMAPS).
    pub async fn connect_tls(ip: IpAddr, port: u16, sni: &str, timeout: Duration) -> Result<Self, String> {
        Self::connect(ip, port, timeout).await?.start_tls(sni).await
    }

    /// Upgrades the connection to TLS (after a successful STARTTLS command).
    pub async fn start_tls(self, sni: &str) -> Result<Self, String> {
        let timeout = self.timeout;
        let (tls, info) = tls_handshake(self.io.into_inner(), sni, timeout).await?;
        Ok(Self { io: BufReader::new(Box::new(tls)), timeout, tls: Some(info) })
    }

    pub async fn read_line(&mut self) -> Result<String, String> {
        let timeout = self.timeout;
        let mut buf = Vec::new();
        let fut = async {
            let mut limited = (&mut self.io).take(16 * 1024);
            limited.read_until(b'\n', &mut buf).await
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(0)) => Err("connection closed by server".into()),
            Ok(Ok(_)) => Ok(String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string()),
            Ok(Err(e)) => Err(format!("read error: {e}")),
            Err(_) => Err("timeout waiting for server response".into()),
        }
    }

    pub async fn write_line(&mut self, line: &str) -> Result<(), String> {
        self.write_all(format!("{line}\r\n").as_bytes()).await
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        let timeout = self.timeout;
        let fut = async {
            let s = self.io.get_mut();
            s.write_all(data).await?;
            s.flush().await
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("write error: {e}")),
            Err(_) => Err("timeout while sending".into()),
        }
    }

    pub async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; n];
        match tokio::time::timeout(self.timeout, self.io.read_exact(&mut buf)).await {
            Ok(Ok(_)) => Ok(buf),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err("connection closed by server".into()),
            Ok(Err(e)) => Err(format!("read error: {e}")),
            Err(_) => Err("timeout waiting for server response".into()),
        }
    }
}

/// TLS mode parameter shared by the mail protocol checks.
pub fn tls_mode_param() -> ParamSpec {
    ParamSpec::select(
        "tls",
        "TLS",
        &["starttls", "tls", "none"],
        "starttls",
        "starttls = upgrade a plain connection, tls = implicit TLS (e.g. 465/993/995), none = plain text.",
    )
}

pub fn verify_tls_param() -> ParamSpec {
    ParamSpec::boolean("verify_tls", "Verify TLS certificate", true, "Untrusted, expired or mismatching certificates become CRITICAL.")
}

pub fn response_params(warn: f64, crit: f64) -> [ParamSpec; 2] {
    [
        ParamSpec::number("warn_ms", "Warning response (ms)", warn, "0 disables."),
        ParamSpec::number("crit_ms", "Critical response (ms)", crit, "0 disables."),
    ]
}

/// Name used for SNI / certificate validation: the `sni` param or the host address.
pub fn sni_for(ctx: &CheckContext<'_>) -> String {
    match ctx.str("sni") {
        s if s.is_empty() => super::clean_address(ctx.address).to_string(),
        s => s,
    }
}

/// Port parameter value, falling back to a protocol default when 0/empty.
pub fn port_or(ctx: &CheckContext<'_>, default: u16) -> u16 {
    match ctx.num("port").unwrap_or(0.0) as u16 {
        0 => default,
        p => p,
    }
}

/// Combines response time thresholds and TLS verification into a status.
pub fn evaluate(ctx: &CheckContext<'_>, ms: f64, tls: Option<&TlsInfo>) -> (Status, Option<String>) {
    let mut status = Status::from_thresholds(ms, ctx.threshold("warn_ms"), ctx.threshold("crit_ms"));
    let mut note = None;
    if let Some(err) = tls.and_then(|t| t.verify_error.clone()) {
        note = Some(format!("certificate problem: {err}"));
        if ctx.bool("verify_tls") {
            status = Status::Critical;
        }
    }
    (status, note)
}
