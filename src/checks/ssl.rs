use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::{clean_address, resolve, CheckContext, CheckPlugin, CheckResult, ParamSpec, PluginInfo, Status};

/// The crypto provider used for certificate checks. `ring` is deprecated in
/// rustls only because it lacks post-quantum key exchange, which is irrelevant
/// for inspecting certificates.
#[allow(deprecated)]
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Validates the lifetime (and optionally the trust chain) of a TLS certificate.
pub struct SslCertificate;

/// Verifier that delegates to the WebPKI verifier but only *records* the
/// outcome, so we can still inspect expired or untrusted certificates.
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

/// First CN of a distinguished name; falls back to the raw value for string
/// types `as_str` does not handle (e.g. T61String) and to the full DN.
fn common_name(name: &x509_parser::x509::X509Name) -> String {
    name.iter_common_name()
        .next()
        .map(|cn| cn.as_str().map(str::to_string).unwrap_or_else(|_| String::from_utf8_lossy(cn.attr_value().data).into_owned()))
        .unwrap_or_else(|| name.to_string())
}

#[async_trait]
impl CheckPlugin for SslCertificate {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            id: "ssl_certificate".into(),
            name: "SSL Certificate".into(),
            description: "Connects via TLS and validates the remaining lifetime of the server certificate.".into(),
            kind: "builtin",
            params: vec![
                ParamSpec::number("port", "Port", 443.0, ""),
                ParamSpec::string("sni", "Server name (SNI)", "", "Optional. Defaults to the host address."),
                ParamSpec::number("warn_days", "Warning (days left)", 30.0, ""),
                ParamSpec::number("crit_days", "Critical (days left)", 14.0, ""),
                ParamSpec::boolean("verify_chain", "Verify chain & hostname", true, "Untrusted chains or name mismatches become CRITICAL."),
                ParamSpec::ip_version(),
            ],
        }
    }

    async fn run(&self, ctx: &CheckContext<'_>) -> CheckResult {
        let ip = match resolve(ctx.address, ctx.ip_pref()).await {
            Ok(ip) => ip,
            Err(e) => return CheckResult::unknown(e),
        };
        let port = ctx.num("port").unwrap_or(443.0) as u16;
        let sni = match ctx.str("sni") {
            s if s.is_empty() => clean_address(ctx.address).to_string(),
            s => s,
        };
        let server_name = match sni.parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => match ServerName::try_from(sni.clone()) {
                Ok(n) => n,
                Err(e) => return CheckResult::unknown(format!("invalid server name '{sni}': {e}")),
            },
        };

        let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let inner = match WebPkiServerVerifier::builder_with_provider(Arc::new(roots), crypto_provider()).build() {
            Ok(v) => v,
            Err(e) => return CheckResult::unknown(format!("building verifier: {e}")),
        };
        let verifier = Arc::new(RecordingVerifier { inner, error: Mutex::new(None) });
        let config = match ClientConfig::builder_with_provider(crypto_provider()).with_safe_default_protocol_versions() {
            Ok(b) => b,
            Err(e) => return CheckResult::unknown(format!("TLS setup: {e}")),
        };
        let config = config
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));

        let target = SocketAddr::new(ip, port);
        let tcp = match tokio::time::timeout(ctx.timeout, TcpStream::connect(target)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return CheckResult::critical(format!("cannot connect to {target}: {e}")),
            Err(_) => return CheckResult::critical(format!("connection to {target} timed out")),
        };
        let tls = match tokio::time::timeout(ctx.timeout, connector.connect(server_name, tcp)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return CheckResult::critical(format!("TLS handshake with {target} failed: {e}")),
            Err(_) => return CheckResult::critical(format!("TLS handshake with {target} timed out")),
        };
        let der = match tls.get_ref().1.peer_certificates().and_then(|c| c.first()) {
            Some(c) => c.to_vec(),
            None => return CheckResult::critical("server presented no certificate"),
        };
        let (_, cert) = match x509_parser::parse_x509_certificate(&der) {
            Ok(c) => c,
            Err(e) => return CheckResult::unknown(format!("cannot parse certificate: {e}")),
        };

        let now = chrono::Utc::now().timestamp();
        let not_after = cert.validity().not_after.timestamp();
        let not_before = cert.validity().not_before.timestamp();
        let days_left = (not_after - now) as f64 / 86400.0;
        let expires = chrono::DateTime::from_timestamp(not_after, 0)
            .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_default();
        let subject = common_name(cert.subject());
        let issuer = common_name(cert.issuer());

        let warn = ctx.num("warn_days").unwrap_or(30.0);
        let crit = ctx.num("crit_days").unwrap_or(14.0);
        let (mut status, mut msg) = if days_left < 0.0 {
            (Status::Critical, format!("certificate '{subject}' EXPIRED {:.0} days ago ({expires})", -days_left))
        } else if not_before > now {
            (Status::Critical, format!("certificate '{subject}' not valid before {}", cert.validity().not_before))
        } else {
            let st = if days_left < crit {
                Status::Critical
            } else if days_left < warn {
                Status::Warning
            } else {
                Status::Ok
            };
            (st, format!("certificate '{subject}' valid for {days_left:.0} more days (until {expires})"))
        };
        msg.push_str(&format!(", issuer '{issuer}'"));

        let chain_error = verifier.error.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(err) = chain_error {
            // Expiry is already reported above, avoid a duplicate verdict.
            if !err.to_lowercase().contains("expired") {
                msg.push_str(&format!(" - verification failed: {err}"));
                if ctx.bool("verify_chain") {
                    status = Status::Critical;
                }
            }
        }

        CheckResult::new(status, msg).with_metric("days_left", days_left, "d")
    }
}
