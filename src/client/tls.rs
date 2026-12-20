//! Certificate verification policy for HTTPS / WSS connections.
//!
//! Loxone Miniservers are usually reached by IP address, while their
//! certificate is a public one (Let's Encrypt) issued for
//! `*.{serial}.dyndns.loxonecloud.com`. Plain WebPKI verification therefore
//! fails on the name. [`TlsMode::LoxoneCloud`], the default, verifies the chain
//! as usual but checks the name against the Miniserver's serial number instead
//! of the address dialled: no trust on first use, and it keeps working when the
//! certificate is renewed every few months, whatever its key.
//!
//! # Security caveats
//!
//! * [`TlsMode::LoxoneCloud`] without a serial learns it from the first
//!   certificate that chains to a public root and carries a Loxone Cloud name.
//!   Forging that takes a valid Loxone Cloud certificate and its private key,
//!   not just any certificate, but only a configured serial removes the
//!   question entirely. [`TlsContext::serial`] reports the learned one so an
//!   application can persist it.
//!
//! * [`TlsMode::PinOnFirstUse`] is *trust on first use*. The pin is learned
//!   either from the first TLS handshake or from `jdev/sys/getcertificate`,
//!   both of which are unauthenticated at that point. An attacker who is in
//!   position during the very first connect can therefore have their own key
//!   pinned. Only [`TlsMode::Pinned`] with an out-of-band fingerprint is free
//!   of that window.
//! * Chain validation against the *Loxone Root Certificate* — which the
//!   protocol document recommends — is deliberately **not** implemented. The
//!   pin modes verify the leaf public key only; the issuing chain is logged but
//!   not trusted.
//! * The pin modes also skip hostname verification, because the certificate
//!   name virtually never matches the address the client dials.

use crate::error::{Error, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex, OnceLock};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};

/// How server certificates are verified.
///
/// See the [module documentation](self) for the security properties of each
/// variant.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsMode {
    /// WebPKI verification of the chain, with the name checked against the
    /// Miniserver's Loxone Cloud name, `*.{serial}.dyndns.loxonecloud.com`,
    /// rather than the address dialled. Default, with `serial: None`.
    ///
    /// `serial` is the twelve hex digits on the device and in Loxone Config
    /// (colons and dashes are ignored). `None` learns it from the first
    /// certificate that passes; see the [module documentation](self).
    LoxoneCloud {
        /// The Miniserver's serial number, or `None` to learn it.
        serial: Option<String>,
    },
    /// Full WebPKI verification against the Mozilla root store, name included:
    /// for a Miniserver reached by a name its certificate carries.
    WebPki,
    /// Trust the first certificate seen and pin its SPKI for the process
    /// lifetime.
    PinOnFirstUse,
    /// Accept only a certificate whose SPKI hashes to `spki_sha256`.
    Pinned {
        /// SHA-256 over the DER-encoded `SubjectPublicKeyInfo` of the leaf.
        spki_sha256: [u8; 32],
    },
    /// Accept any certificate. Explicit opt-out of all verification.
    Insecure,
}

impl Default for TlsMode {
    fn default() -> Self {
        Self::LoxoneCloud { serial: None }
    }
}

impl TlsMode {
    fn pins(&self) -> bool {
        matches!(self, Self::PinOnFirstUse | Self::Pinned { .. })
    }
}

/// A reusable [`TlsConnector`] plus the pin state shared by all connections.
///
/// Cloning is cheap and shares both the rustls configuration and the learned
/// pin, so a single context should be built per client and reused across
/// reconnects.
#[derive(Clone)]
pub struct TlsContext {
    mode: TlsMode,
    pin: Arc<Mutex<Option<[u8; 32]>>>,
    /// The Miniserver serial in [`TlsMode::LoxoneCloud`], configured or learned.
    serial: Arc<Mutex<Option<String>>>,
    connector: TlsConnector,
}

impl std::fmt::Debug for TlsContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsContext")
            .field("mode", &self.mode)
            .field("pinned", &self.pinned_spki().is_some())
            .field("serial", &self.serial())
            .finish()
    }
}

impl TlsContext {
    /// Build the rustls configuration for `mode` once.
    pub fn new(mode: TlsMode) -> Result<Self> {
        let pin: Arc<Mutex<Option<[u8; 32]>>> = match &mode {
            TlsMode::Pinned { spki_sha256 } => Arc::new(Mutex::new(Some(*spki_sha256))),
            _ => Arc::new(Mutex::new(None)),
        };

        let serial = Arc::new(Mutex::new(match &mode {
            TlsMode::LoxoneCloud {
                serial: Some(configured),
            } => Some(normalize_serial(configured)?),
            _ => None,
        }));

        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls(e.to_string()))?;

        let config = match &mode {
            TlsMode::LoxoneCloud { .. } => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(LoxoneCloudVerifier::new(
                    public_roots(),
                    Arc::clone(&serial),
                )?))
                .with_no_client_auth(),
            TlsMode::WebPki => builder
                .with_root_certificates(public_roots())
                .with_no_client_auth(),
            TlsMode::PinOnFirstUse | TlsMode::Pinned { .. } => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SpkiPinVerifier {
                    pin: Arc::clone(&pin),
                    learn: matches!(mode, TlsMode::PinOnFirstUse),
                }))
                .with_no_client_auth(),
            TlsMode::Insecure => {
                warn!("TLS certificate verification is disabled for this client");
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
                    .with_no_client_auth()
            }
        };

        Ok(Self {
            mode,
            pin,
            serial,
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    /// The configured policy.
    pub fn mode(&self) -> &TlsMode {
        &self.mode
    }

    /// The shared connector; clones share one connection-independent config.
    pub fn connector(&self) -> TlsConnector {
        self.connector.clone()
    }

    /// The currently enforced SPKI fingerprint, if any.
    pub fn pinned_spki(&self) -> Option<[u8; 32]> {
        *lock(&self.pin)
    }

    /// The Miniserver's serial number in [`TlsMode::LoxoneCloud`]: as
    /// configured, or as learned from its certificate (upper case, no
    /// separators). `None` before the first TLS connection learned it, and in
    /// every other mode.
    pub fn serial(&self) -> Option<String> {
        lock(&self.serial).clone()
    }

    /// Whether a pin still has to be learned from `jdev/sys/getcertificate`.
    pub fn needs_pin_bootstrap(&self) -> bool {
        self.mode.pins() && self.pinned_spki().is_none()
    }

    /// Adopt `spki` as the pin, or fail if a different one is already enforced.
    ///
    /// Called with the fingerprint derived from `jdev/sys/getcertificate`.
    pub fn adopt_spki(&self, spki: [u8; 32]) -> Result<()> {
        if !self.mode.pins() {
            return Ok(());
        }
        let mut slot = lock(&self.pin);
        match *slot {
            Some(existing) if existing == spki => {
                debug!(spki = %hex::encode(spki), "certificate pin confirmed");
                Ok(())
            }
            Some(existing) => Err(Error::TlsPinMismatch {
                expected: hex::encode(existing),
                actual: hex::encode(spki),
            }),
            None => {
                warn!(
                    spki = %hex::encode(spki),
                    "pinning Miniserver certificate on first use; the pin was learned over an \
                     unauthenticated channel and is not chain-verified"
                );
                *slot = Some(spki);
                Ok(())
            }
        }
    }
}

/// The Mozilla root store, as bundled by `webpki-roots`.
fn public_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// Domain under which Loxone issues each Miniserver its certificate.
const LOXONE_CLOUD_DOMAIN: &str = "dyndns.loxonecloud.com";

/// A configured serial in canonical form: twelve hex digits, upper case.
fn normalize_serial(serial: &str) -> Result<String> {
    let digits: String = serial
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' '))
        .collect::<String>()
        .to_ascii_uppercase();
    if digits.len() == 12 && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(digits)
    } else {
        Err(Error::Tls(format!(
            "Miniserver serial {serial:?} is not twelve hex digits"
        )))
    }
}

/// The serial a certificate names: from a DNS name of the form
/// `*.{serial}.dyndns.loxonecloud.com` in its subject alternative names.
fn serial_from_cert(cert_der: &[u8]) -> Option<String> {
    use x509_cert::ext::pkix::SubjectAltName;
    use x509_cert::ext::pkix::name::GeneralName;

    let cert = Certificate::from_der(cert_der).ok()?;
    let (_, san) = cert
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .ok()??;
    san.0.iter().find_map(|name| match name {
        GeneralName::DnsName(dns) => {
            let rest = dns.as_str().strip_prefix("*.")?;
            let (serial, domain) = rest.split_once('.')?;
            if !domain.eq_ignore_ascii_case(LOXONE_CLOUD_DOMAIN) {
                return None;
            }
            normalize_serial(serial).ok()
        }
        _ => None,
    })
}

/// SHA-256 over the DER-encoded `SubjectPublicKeyInfo` of a DER certificate.
pub fn spki_sha256(cert_der: &[u8]) -> Result<[u8; 32]> {
    let cert = Certificate::from_der(cert_der)
        .map_err(|e| Error::Tls(format!("certificate parse: {e}")))?;
    spki_sha256_of(&cert)
}

fn spki_sha256_of(cert: &Certificate) -> Result<[u8; 32]> {
    let der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| Error::Tls(format!("SPKI encode: {e}")))?;
    Ok(Sha256::digest(&der).into())
}

/// Derive the leaf SPKI fingerprint from a PEM certificate chain.
///
/// Per the protocol document the root is the *first* certificate of the chain
/// and the Miniserver's own certificate the last, so the fingerprint is taken
/// from the last entry. Subject, issuer and validity of every certificate are
/// logged; the chain itself is not verified.
pub fn spki_sha256_from_pem_chain(pem: &str) -> Result<[u8; 32]> {
    let chain = Certificate::load_pem_chain(pem.as_bytes())
        .map_err(|e| Error::Tls(format!("certificate chain parse: {e}")))?;
    let leaf = chain
        .last()
        .ok_or_else(|| Error::Tls("certificate chain is empty".into()))?;
    for (idx, cert) in chain.iter().enumerate() {
        let tbs = cert.tbs_certificate();
        info!(
            index = idx,
            subject = %tbs.subject(),
            issuer = %tbs.issuer(),
            not_before = %tbs.validity().not_before.to_date_time(),
            not_after = %tbs.validity().not_after.to_date_time(),
            "Miniserver certificate"
        );
    }
    spki_sha256_of(leaf)
}

// rustls 0.23.48 deprecated the ring provider for lacking post-quantum key
// exchange (X25519MLKEM768 exists only in the aws-lc-rs provider). Checked
// against a Gen2 Miniserver in 2026-12 with OpenSSL 3.5: TLS 1.3 with X25519
// succeeds, X25519MLKEM768 alone ends in a handshake_failure alert. Switching to
// aws-lc-rs would buy nothing but a C/cmake build dependency. Revisit if Loxone
// firmware starts offering hybrid PQ groups.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Verifies the leaf public key against a pinned fingerprint.
///
/// Handshake signatures are verified normally, so a matching pin proves the
/// peer holds the corresponding private key. Chain and hostname are not
/// checked.
#[derive(Debug)]
struct SpkiPinVerifier {
    pin: Arc<Mutex<Option<[u8; 32]>>>,
    learn: bool,
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let presented =
            spki_sha256(end_entity.as_ref()).map_err(|e| rustls::Error::General(e.to_string()))?;
        let mut slot = lock(&self.pin);
        match *slot {
            Some(expected) if expected == presented => Ok(ServerCertVerified::assertion()),
            Some(_) => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )),
            None if self.learn => {
                warn!(
                    spki = %hex::encode(presented),
                    "pinning Miniserver certificate on first use; the pin was learned over an \
                     unauthenticated channel and is not chain-verified"
                );
                *slot = Some(presented);
                Ok(ServerCertVerified::assertion())
            }
            None => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Backs [`TlsMode::LoxoneCloud`]: WebPKI verification of the chain, with the
/// name checked against the Miniserver's serial rather than the dialled address.
#[derive(Debug)]
struct LoxoneCloudVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    serial: Arc<Mutex<Option<String>>>,
}

impl LoxoneCloudVerifier {
    fn new(roots: rustls::RootCertStore, serial: Arc<Mutex<Option<String>>>) -> Result<Self> {
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider(),
        )
        .build()
        .map_err(|e| Error::Tls(e.to_string()))?;
        Ok(Self { inner, serial })
    }
}

impl ServerCertVerifier for LoxoneCloudVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let known = lock(&self.serial).clone();
        let serial = match known.clone() {
            Some(serial) => serial,
            None => serial_from_cert(end_entity.as_ref()).ok_or(
                rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName),
            )?,
        };
        // Any label matches the wildcard; the serial is what has to.
        let name = ServerName::try_from(format!("miniserver.{serial}.{LOXONE_CLOUD_DOMAIN}"))
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let verified =
            self.inner
                .verify_server_cert(end_entity, intermediates, &name, ocsp_response, now)?;
        if known.is_none() {
            let mut slot = lock(&self.serial);
            match slot.as_deref() {
                None => {
                    info!(serial = %serial, "learned the Miniserver serial from its certificate");
                    *slot = Some(serial);
                }
                // Another connection learned first; this one has to agree.
                Some(learned) if learned != serial => {
                    return Err(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::NotValidForName,
                    ));
                }
                Some(_) => {}
            }
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Accepts every certificate — backs [`TlsMode::Insecure`].
#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Self-signed P-256 certificate, `CN=loxone-test`. Its DER-encoded SPKI
    /// hashes to [`LEAF_SPKI_SHA256`] (cross-checked with `openssl dgst`).
    const LEAF_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBgDCCASegAwIBAgIUCAWO3OcJ1bc6jZQLKcLIzJxlg54wCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLbG94b25lLXRlc3QwHhcNMjYwODA1MjAxNDMxWhcNMzYwODAy
MjAxNDMxWjAWMRQwEgYDVQQDDAtsb3hvbmUtdGVzdDBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABLz6r6SZiwNvSmSLU6dIO1FWCramxvTybGCfRX+RMxLCbnMSfGNf
J+zTIe/AjAH4bNFHaMUgFEbASg6aGCtTHbijUzBRMB0GA1UdDgQWBBQ4kpn258OK
/gqi9DHaOndr8CbY1DAfBgNVHSMEGDAWgBQ4kpn258OK/gqi9DHaOndr8CbY1DAP
BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIAfgbNJOl24bCBDDVG21
Zxnz8JCYkAxQCb/OuRUhuWRWAiA3LusHaEstgKoobMbjdssGbZVBHiaH+pzUsHmk
8znXJw==
-----END CERTIFICATE-----
";

    /// Self-signed P-256 certificate, `CN=loxone-test-root`.
    const ROOT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBizCCATGgAwIBAgIUfafIu/sdEwinPGrD3CaZZA41jF4wCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQbG94b25lLXRlc3Qtcm9vdDAeFw0yNjA4MDUyMDE0MzZaFw0z
NjA4MDIyMDE0MzZaMBsxGTAXBgNVBAMMEGxveG9uZS10ZXN0LXJvb3QwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATw2y8OxfihpGRwSlYxNpwGQ7rYvcz2uRrZCKHf
fZ1yatGJjW2gPgufGaVzaRDLhUa3feDZ7qf+w24+Imw48FBwo1MwUTAdBgNVHQ4E
FgQU/9rfwmymaYkvYVGCzyhrYOrLZ+YwHwYDVR0jBBgwFoAU/9rfwmymaYkvYVGC
zyhrYOrLZ+YwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEAtUw3
L/GUP+zngMsTnGdVNOOHxyHsiI8AsqnGp8xXB/sCIAfxqCF7wOOjEYhazKiKlVWP
Etr5+6jfwEn7WT6y8WOG
-----END CERTIFICATE-----
";

    const LEAF_SPKI_SHA256: &str =
        "4a3650e743d13d5b39bd673a5bdedf5a7f264ba013a9a7eb39151eac2cfdf9b0";

    /// Throwaway test PKI (openssl, valid for a century): a root, and leaves
    /// for `*.504F94A0B1C2.dyndns.loxonecloud.com`, the same under another
    /// serial, and `miniserver.example.com`.
    const TEST_ROOT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBiDCCAS6gAwIBAgIUUN9q0AzyDh4aBmC3q+riAHCfJp8wCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWbG94d2Vic29ja2V0IHRlc3Qgcm9vdDAgFw0yNjEyMjAxMDEw
NTdaGA8yMTI2MTEyNjEwMTA1N1owITEfMB0GA1UEAwwWbG94d2Vic29ja2V0IHRl
c3Qgcm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPrOYYc60+P2vkckFjIu
j5RKah0ImToU1ri2bav6yZrY6eo+VrJkeaaCOZvDqvcgN0ORpKFkDliGUSvVClqm
DWCjQjBAMB0GA1UdDgQWBBQ15olILMrYUa7+IEPq28xjAPTCuTAPBgNVHRMBAf8E
BTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEAkCRukPNW
DGEpCdg9IeYU+Fo3wH92HH1kutDFsyKsXBUCICiPf/6LhyFq99WO2JESDV9vl4S2
uZuEl8nkqYByGlvJ
-----END CERTIFICATE-----
";
    const LOXONE_LEAF_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBuzCCAWKgAwIBAgIUesHMahK5DkLGJOBRKWFc7Wo7YNkwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWbG94d2Vic29ja2V0IHRlc3Qgcm9vdDAgFw0yNjEyMjAxMDEx
MDJaGA8yMTI2MTEyNjEwMTEwMlowMDEuMCwGA1UEAwwlKi41MDRGOTRBMEIxQzIu
ZHluZG5zLmxveG9uZWNsb3VkLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA
BFAOYfWIaJNqDQ3Qr+Quiji0V4cqRYjsHEy660+05R1sj5FnTD7P3hE9MjcFz/9Z
uDGH7pvpCmGYkviMPKuTvuyjZzBlMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQD
AgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMDAGA1UdEQQpMCeCJSouNTA0Rjk0QTBC
MUMyLmR5bmRucy5sb3hvbmVjbG91ZC5jb20wCgYIKoZIzj0EAwIDRwAwRAIgNgr6
dttLAceHYZtjIOB3g/AVsl6JvKH/iT/oGRP/XeICIHmH6SfTJ4804KH+PkQAA6+o
tUsHw5CWVOonh42aH29s
-----END CERTIFICATE-----
";
    const OTHER_SERIAL_LEAF_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBuzCCAWKgAwIBAgIUesHMahK5DkLGJOBRKWFc7Wo7YNowCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWbG94d2Vic29ja2V0IHRlc3Qgcm9vdDAgFw0yNjEyMjAxMDEx
MDJaGA8yMTI2MTEyNjEwMTEwMlowMDEuMCwGA1UEAwwlKi41MDRGOTRGRkZGRkYu
ZHluZG5zLmxveG9uZWNsb3VkLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA
BEZnmYoVPU1wJ1gJQFXkg/Dll7mAnoFc4N19i6DW2+JIC3RSJV1PN+nLHuiRjJLk
5iwvvwFgGQzaGyncKGD45wajZzBlMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQD
AgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMDAGA1UdEQQpMCeCJSouNTA0Rjk0RkZG
RkZGLmR5bmRucy5sb3hvbmVjbG91ZC5jb20wCgYIKoZIzj0EAwIDRwAwRAIgJ1B5
GSbvk+I6VzD9WNOpV4Gc2zVOhpYl2Hl9DMkvEtACIFbJ753IwYedShwnVVYztvRr
1ecOsVQD+38wGV0lW/gb
-----END CERTIFICATE-----
";
    const FOREIGN_LEAF_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBnjCCAUSgAwIBAgIUesHMahK5DkLGJOBRKWFc7Wo7YNswCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWbG94d2Vic29ja2V0IHRlc3Qgcm9vdDAgFw0yNjEyMjAxMDEx
MDJaGA8yMTI2MTEyNjEwMTEwMlowITEfMB0GA1UEAwwWbWluaXNlcnZlci5leGFt
cGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHrG67QG1i/SFWFvmDmA
ZnMd7qZlfNEdwqKaSEhHpnFF3JdzOjuRMu8GHea9uR18e9C9GOSrz/lbPuA7PaDi
7hKjWDBWMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoG
CCsGAQUFBwMBMCEGA1UdEQQaMBiCFm1pbmlzZXJ2ZXIuZXhhbXBsZS5jb20wCgYI
KoZIzj0EAwIDSAAwRQIhAPm2qv0tQc1oL7l8VOCGbEcxPsUurS+MbLfVJNJDnxQg
AiAmtGyUcIqLwQKKvDZDmvBYnvdwiBZ7kpMj73u1AyMc/g==
-----END CERTIFICATE-----
";

    fn der(pem: &str) -> CertificateDer<'static> {
        CertificateDer::from(
            Certificate::load_pem_chain(pem.as_bytes()).unwrap()[0]
                .to_der()
                .unwrap(),
        )
    }

    fn verifier(serial: Option<&str>) -> (LoxoneCloudVerifier, Arc<Mutex<Option<String>>>) {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der(TEST_ROOT_PEM)).unwrap();
        let slot = Arc::new(Mutex::new(serial.map(|s| normalize_serial(s).unwrap())));
        (
            LoxoneCloudVerifier::new(roots, Arc::clone(&slot)).unwrap(),
            slot,
        )
    }

    fn check(v: &LoxoneCloudVerifier, leaf: &str) -> std::result::Result<(), rustls::Error> {
        let dialled = ServerName::try_from("192.168.0.88").unwrap();
        // Inside the test certificates' validity.
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_900_000_000));
        v.verify_server_cert(&der(leaf), &[], &dialled, &[], now)
            .map(|_| ())
    }

    #[test]
    fn loxone_cloud_is_the_default() {
        assert_eq!(TlsMode::default(), TlsMode::LoxoneCloud { serial: None });
    }

    #[test]
    fn a_configured_serial_is_enforced_whatever_address_was_dialled() {
        let (v, _) = verifier(Some("50:4f:94:a0:b1:c2"));
        check(&v, LOXONE_LEAF_PEM).expect("the Miniserver's own certificate");
        assert!(
            check(&v, OTHER_SERIAL_LEAF_PEM).is_err(),
            "another Miniserver"
        );
        assert!(check(&v, FOREIGN_LEAF_PEM).is_err(), "not a Loxone name");
    }

    #[test]
    fn the_serial_is_learned_once_and_then_held() {
        let (v, slot) = verifier(None);
        check(&v, LOXONE_LEAF_PEM).expect("learns");
        assert_eq!(slot.lock().unwrap().as_deref(), Some("504F94A0B1C2"));
        assert!(check(&v, OTHER_SERIAL_LEAF_PEM).is_err(), "a second serial");
        check(&v, LOXONE_LEAF_PEM).expect("the learned one again");
    }

    #[test]
    fn nothing_is_learned_from_a_certificate_that_fails() {
        let (v, slot) = verifier(None);
        assert!(check(&v, FOREIGN_LEAF_PEM).is_err());
        // Right name, wrong chain: the self-signed test leaf has no path to
        // the root.
        assert!(check(&v, LEAF_PEM).is_err());
        assert_eq!(*slot.lock().unwrap(), None);
    }

    #[test]
    fn serials_are_normalized_and_validated() {
        assert_eq!(
            normalize_serial("50:4f:94:a0:b1:c2").unwrap(),
            "504F94A0B1C2"
        );
        assert_eq!(normalize_serial("504F94-A0B1C2").unwrap(), "504F94A0B1C2");
        for bad in ["", "504F94A0B1", "504F94A0B1C2D3", "ZZ4F94A0B1C2"] {
            assert!(normalize_serial(bad).is_err(), "{bad:?}");
            assert!(
                TlsContext::new(TlsMode::LoxoneCloud {
                    serial: Some(bad.into())
                })
                .is_err()
            );
        }
        let ctx = TlsContext::new(TlsMode::LoxoneCloud {
            serial: Some("504f94a0b1c2".into()),
        })
        .unwrap();
        assert_eq!(ctx.serial().as_deref(), Some("504F94A0B1C2"));
    }

    #[test]
    fn pinned_mode_starts_with_its_pin() {
        let ctx = TlsContext::new(TlsMode::Pinned {
            spki_sha256: [7; 32],
        })
        .unwrap();
        assert_eq!(ctx.pinned_spki(), Some([7; 32]));
        assert!(!ctx.needs_pin_bootstrap());
    }

    #[test]
    fn tofu_mode_needs_bootstrap_then_locks_in() {
        let ctx = TlsContext::new(TlsMode::PinOnFirstUse).unwrap();
        assert!(ctx.needs_pin_bootstrap());
        ctx.adopt_spki([1; 32]).unwrap();
        assert_eq!(ctx.pinned_spki(), Some([1; 32]));
        assert!(!ctx.needs_pin_bootstrap());
        ctx.adopt_spki([1; 32]).unwrap();
        assert!(matches!(
            ctx.adopt_spki([2; 32]),
            Err(Error::TlsPinMismatch { .. })
        ));
    }

    #[test]
    fn non_pinning_modes_ignore_adopted_spki() {
        let ctx = TlsContext::new(TlsMode::WebPki).unwrap();
        assert_eq!(ctx.serial(), None);
        assert!(!ctx.needs_pin_bootstrap());
        ctx.adopt_spki([3; 32]).unwrap();
        assert_eq!(ctx.pinned_spki(), None);
    }

    #[test]
    fn spki_matches_openssl() {
        let der = Certificate::load_pem_chain(LEAF_PEM.as_bytes()).unwrap()[0]
            .to_der()
            .unwrap();
        assert_eq!(hex::encode(spki_sha256(&der).unwrap()), LEAF_SPKI_SHA256);
    }

    #[test]
    fn chain_fingerprint_uses_the_last_certificate() {
        let root_first = format!("{ROOT_PEM}{LEAF_PEM}");
        assert_eq!(
            hex::encode(spki_sha256_from_pem_chain(&root_first).unwrap()),
            LEAF_SPKI_SHA256
        );
        assert_eq!(
            hex::encode(spki_sha256_from_pem_chain(LEAF_PEM).unwrap()),
            LEAF_SPKI_SHA256
        );
        assert_ne!(
            hex::encode(spki_sha256_from_pem_chain(ROOT_PEM).unwrap()),
            LEAF_SPKI_SHA256
        );
    }

    #[test]
    fn malformed_input_is_rejected() {
        assert!(spki_sha256_from_pem_chain("not a certificate").is_err());
        assert!(spki_sha256(b"\x00\x01\x02").is_err());
    }
}
