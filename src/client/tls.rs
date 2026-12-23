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
//! * A Miniserver without internet access cannot renew its certificate, which
//!   then expires. [`ExpiredCertificates`] lets [`TlsMode::LoxoneCloud`] go on
//!   accepting it, but only with the key of the last certificate that passed
//!   in full ([`TlsContext::known_spki`]), so the expiry date stops limiting
//!   that one key and no other. [`ExpiredCertificates::KnownKeyOrFirstContact`]
//!   also accepts an expired certificate when no key is known yet: once, for
//!   any key Loxone ever certified for that serial.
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
    /// rather than the address dialled. Default, with
    /// [`LoxoneCloudOptions::default`]; see there and the
    /// [module documentation](self).
    LoxoneCloud(LoxoneCloudOptions),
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
        Self::LoxoneCloud(LoxoneCloudOptions::default())
    }
}

/// Settings of [`TlsMode::LoxoneCloud`], built from [`Default`] with the
/// `with_*` methods.
///
/// ```
/// use loxwebsocket::{ExpiredCertificates, LoxoneCloudOptions, TlsMode};
///
/// let mode = TlsMode::LoxoneCloud(
///     LoxoneCloudOptions::default()
///         .with_serial("50:4F:94:A0:B1:C2")
///         .with_expired(ExpiredCertificates::KnownKey),
/// );
/// # let _ = mode;
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoxoneCloudOptions {
    /// The Miniserver's serial number: the twelve hex digits on the device
    /// and in Loxone Config (colons and dashes are ignored). `None` learns it
    /// from the first certificate that passes.
    pub serial: Option<String>,
    /// SHA-256 over the `SubjectPublicKeyInfo` of the last certificate that
    /// passed in full, as [`TlsContext::known_spki`] reported it. Only
    /// consulted for expired certificates; a valid one replaces it.
    pub known_spki_sha256: Option<[u8; 32]>,
    /// What to do with an expired certificate.
    pub expired: ExpiredCertificates,
}

impl LoxoneCloudOptions {
    /// The serial to insist on.
    pub fn with_serial(mut self, serial: impl Into<String>) -> Self {
        self.serial = Some(serial.into());
        self
    }

    /// The key a previous run learned, from [`TlsContext::known_spki`].
    pub fn with_known_spki(mut self, spki_sha256: [u8; 32]) -> Self {
        self.known_spki_sha256 = Some(spki_sha256);
        self
    }

    /// The policy for expired certificates.
    pub fn with_expired(mut self, expired: ExpiredCertificates) -> Self {
        self.expired = expired;
        self
    }
}

/// How [`TlsMode::LoxoneCloud`] treats a certificate that has expired but is
/// otherwise in order: right chain, right serial.
///
/// A certificate that is not valid yet is refused under every policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExpiredCertificates {
    /// Refuse it, like any WebPKI client.
    #[default]
    Reject,
    /// Accept it only with the known key: the one of the last certificate
    /// that passed in full, learned or configured.
    KnownKey,
    /// As [`KnownKey`](Self::KnownKey), and when no key is known yet, accept
    /// the first expired certificate and learn its key. That once accepts any
    /// key Loxone ever certified for the serial, and without a configured
    /// serial for any Miniserver at all: configure the serial with it.
    KnownKeyOrFirstContact,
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
    /// The key of the last certificate that passed in [`TlsMode::LoxoneCloud`].
    known_key: Arc<Mutex<Option<[u8; 32]>>>,
    connector: TlsConnector,
}

impl std::fmt::Debug for TlsContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsContext")
            .field("mode", &self.mode)
            .field("pinned", &self.pinned_spki().is_some())
            .field("serial", &self.serial())
            .field("known_key", &self.known_spki().is_some())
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
            TlsMode::LoxoneCloud(LoxoneCloudOptions {
                serial: Some(configured),
                ..
            }) => Some(normalize_serial(configured)?),
            _ => None,
        }));
        let known_key = Arc::new(Mutex::new(match &mode {
            TlsMode::LoxoneCloud(options) => options.known_spki_sha256,
            _ => None,
        }));

        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls(e.to_string()))?;

        let config = match &mode {
            TlsMode::LoxoneCloud(options) => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(LoxoneCloudVerifier::new(
                    public_roots(),
                    Arc::clone(&serial),
                    Arc::clone(&known_key),
                    options.expired,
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
            known_key,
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

    /// In [`TlsMode::LoxoneCloud`], the SPKI fingerprint of the last
    /// certificate that passed in full, or the one configured as
    /// [`LoxoneCloudOptions::known_spki_sha256`]. An application that tolerates
    /// [expired certificates](ExpiredCertificates) stores it and configures it
    /// on the next start. `None` in every other mode.
    pub fn known_spki(&self) -> Option<[u8; 32]> {
        *lock(&self.known_key)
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
    known_key: Arc<Mutex<Option<[u8; 32]>>>,
    expired: ExpiredCertificates,
}

impl LoxoneCloudVerifier {
    fn new(
        roots: rustls::RootCertStore,
        serial: Arc<Mutex<Option<String>>>,
        known_key: Arc<Mutex<Option<[u8; 32]>>>,
        expired: ExpiredCertificates,
    ) -> Result<Self> {
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider(),
        )
        .build()
        .map_err(|e| Error::Tls(e.to_string()))?;
        Ok(Self {
            inner,
            serial,
            known_key,
            expired,
        })
    }

    /// Hold the serial a certificate was verified against, or refuse it if
    /// another connection learned a different one in the meantime.
    fn settle_serial(&self, serial: String) -> std::result::Result<(), rustls::Error> {
        let mut slot = lock(&self.serial);
        match slot.as_deref() {
            None => {
                // Info lines end up in bug reports, and the serial names the
                // Miniserver's public address.
                info!("learned the Miniserver serial from its certificate");
                debug!(serial = %serial, "learned serial");
                *slot = Some(serial);
                Ok(())
            }
            Some(held) if held != serial => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            )),
            Some(_) => Ok(()),
        }
    }

    /// An expired certificate under [`ExpiredCertificates`]: verified as of
    /// a moment inside the validity of every certificate presented, then held
    /// against the known key. `refusal` is what the real time gave.
    fn verify_expired(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        serial: &str,
        ocsp_response: &[u8],
        refusal: rustls::Error,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if self.expired == ExpiredCertificates::Reject {
            return Err(refusal);
        }
        let Some(then) = last_valid_moment(end_entity, intermediates) else {
            return Err(refusal);
        };
        // Fails, among others, on a chain no single moment covers.
        let verified = self
            .inner
            .verify_server_cert(end_entity, intermediates, name, ocsp_response, then)
            .map_err(|_| refusal.clone())?;
        let presented =
            spki_sha256(end_entity.as_ref()).map_err(|e| rustls::Error::General(e.to_string()))?;
        let mut known = lock(&self.known_key);
        match *known {
            Some(key) if key == presented => {
                warn!(
                    spki = %hex::encode(presented),
                    "accepting the Miniserver's expired certificate: its key is the known one"
                );
            }
            None if self.expired == ExpiredCertificates::KnownKeyOrFirstContact => {
                warn!(
                    spki = %hex::encode(presented),
                    "accepting the Miniserver's expired certificate on first contact and \
                     learning its key; from now on only this key is accepted while expired"
                );
                // A racing connection may have settled another serial: then
                // this key must not become the known one.
                self.settle_serial(serial.to_owned())?;
                *known = Some(presented);
            }
            Some(_) => {
                warn!(
                    spki = %hex::encode(presented),
                    "refusing the Miniserver's expired certificate: its key is not the known one"
                );
                return Err(refusal);
            }
            None => {
                warn!(
                    "refusing the Miniserver's expired certificate: no key is known to hold it \
                     against"
                );
                return Err(refusal);
            }
        }
        Ok(verified)
    }
}

/// One second before the earliest expiry among the certificates presented:
/// the latest moment at which all of them can still be valid.
fn last_valid_moment(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Option<UnixTime> {
    std::iter::once(end_entity)
        .chain(intermediates)
        .map(|der| {
            let cert = Certificate::from_der(der.as_ref()).ok()?;
            Some(
                cert.tbs_certificate()
                    .validity()
                    .not_after
                    .to_unix_duration(),
            )
        })
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .min()
        .and_then(|t| t.checked_sub(std::time::Duration::from_secs(1)))
        .map(UnixTime::since_unix_epoch)
}

fn is_expiry(error: &rustls::Error) -> bool {
    matches!(
        error,
        rustls::Error::InvalidCertificate(
            rustls::CertificateError::Expired | rustls::CertificateError::ExpiredContext { .. }
        )
    )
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
        let serial = match lock(&self.serial).clone() {
            Some(serial) => serial,
            None => serial_from_cert(end_entity.as_ref()).ok_or(
                rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName),
            )?,
        };
        // Any label matches the wildcard; the serial is what has to.
        let name = ServerName::try_from(format!("miniserver.{serial}.{LOXONE_CLOUD_DOMAIN}"))
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        match self
            .inner
            .verify_server_cert(end_entity, intermediates, &name, ocsp_response, now)
        {
            Ok(verified) => {
                self.settle_serial(serial)?;
                let presented = spki_sha256(end_entity.as_ref())
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
                let mut known = lock(&self.known_key);
                if *known != Some(presented) {
                    debug!(spki = %hex::encode(presented), "Miniserver certificate key recorded");
                    *known = Some(presented);
                }
                Ok(verified)
            }
            Err(refusal) if is_expiry(&refusal) => {
                let verified = self.verify_expired(
                    end_entity,
                    intermediates,
                    &name,
                    &serial,
                    ocsp_response,
                    refusal,
                )?;
                self.settle_serial(serial)?;
                Ok(verified)
            }
            Err(refusal) => Err(refusal),
        }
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

    /// An intermediate under [`TEST_ROOT_PEM`] that expires on 2027-01-19, and
    /// a leaf for the same serial as [`LOXONE_LEAF_PEM`], with another key,
    /// issued by it and expiring on 2027-02-18: the intermediate runs out
    /// first.
    const SHORT_INTERMEDIATE_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBczCCARigAwIBAgIUesHMahK5DkLGJOBRKWFc7Wo7YNwwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWbG94d2Vic29ja2V0IHRlc3Qgcm9vdDAeFw0yNjEyMjAxNDI5
MTlaFw0yNzAxMTkxNDI5MTlaMCkxJzAlBgNVBAMMHmxveHdlYnNvY2tldCB0ZXN0
IGludGVybWVkaWF0ZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBL4JOdkA/52
JaHn41ChwiA3j5pCqhvnA+3ZkAZ4mnHlG+tqqklA4tW48YE3O5EsvMG4YNd8w/U0
CFSjmC3l6WqjJjAkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEG
MAoGCCqGSM49BAMCA0kAMEYCIQDvzam9Q5jXaK8l36hKMm0ZIiRZEzgmis5mxxPl
YbDi7wIhAKQzBJ+E2cO//oaoPIwHmW8r5+PwpHpsQ/X4sJkc310z
-----END CERTIFICATE-----
";
    const VIA_SHORT_INTERMEDIATE_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBwjCCAWigAwIBAgIUFktvnglnYmO0S0iIGSDnA0AvhBowCgYIKoZIzj0EAwIw
KTEnMCUGA1UEAwwebG94d2Vic29ja2V0IHRlc3QgaW50ZXJtZWRpYXRlMB4XDTI2
MTIyMDE0MjkxOVoXDTI3MDIxODE0MjkxOVowMDEuMCwGA1UEAwwlKi41MDRGOTRB
MEIxQzIuZHluZG5zLmxveG9uZWNsb3VkLmNvbTBZMBMGByqGSM49AgEGCCqGSM49
AwEHA0IABFtNxMcTI1wTy8AKXNMBtrJ5m0yna+uE7LR12121jvBA0hr33iV/MDrs
71syVMP3vV8QprclwRhsh6wJ5kogZt+jZzBlMAwGA1UdEwEB/wQCMAAwDgYDVR0P
AQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMDAGA1UdEQQpMCeCJSouNTA0
Rjk0QTBCMUMyLmR5bmRucy5sb3hvbmVjbG91ZC5jb20wCgYIKoZIzj0EAwIDSAAw
RQIhAKB+euqxNujVGiO4yEF+CY+eysdLRSbgmA0AFu4uNOFfAiBHlJ7WRq44VeAI
Gr7/6GAqNydoFTTzhCWo3gZjFaQ9uA==
-----END CERTIFICATE-----
";

    /// Inside the validity of every test certificate.
    const VALID: u64 = 1_797_800_000; // 2026-12-21
    /// Short intermediate expired, its leaf not yet.
    const INTERMEDIATE_EXPIRED: u64 = 1_801_000_000; // 2027-01-27
    /// Every short-lived test certificate expired.
    const ALL_SHORT_EXPIRED: u64 = 1_900_000_000; // 2030
    /// The century-long test certificates expired too.
    const ALL_EXPIRED: u64 = 5_000_000_000; // 2128, after 2126-11-26
    /// Before any test certificate was issued.
    const BEFORE_ISSUE: u64 = 1_700_000_000; // 2023

    fn der(pem: &str) -> CertificateDer<'static> {
        CertificateDer::from(
            Certificate::load_pem_chain(pem.as_bytes()).unwrap()[0]
                .to_der()
                .unwrap(),
        )
    }

    struct Cloud {
        verifier: LoxoneCloudVerifier,
        serial: Arc<Mutex<Option<String>>>,
        known_key: Arc<Mutex<Option<[u8; 32]>>>,
    }

    fn cloud(serial: Option<&str>, known: Option<&str>, expired: ExpiredCertificates) -> Cloud {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der(TEST_ROOT_PEM)).unwrap();
        let serial = Arc::new(Mutex::new(serial.map(|s| normalize_serial(s).unwrap())));
        let known_key = Arc::new(Mutex::new(known.map(key_of)));
        Cloud {
            verifier: LoxoneCloudVerifier::new(
                roots,
                Arc::clone(&serial),
                Arc::clone(&known_key),
                expired,
            )
            .unwrap(),
            serial,
            known_key,
        }
    }

    fn verifier(serial: Option<&str>) -> (LoxoneCloudVerifier, Arc<Mutex<Option<String>>>) {
        let c = cloud(serial, None, ExpiredCertificates::Reject);
        (c.verifier, c.serial)
    }

    fn key_of(pem: &str) -> [u8; 32] {
        spki_sha256(der(pem).as_ref()).unwrap()
    }

    fn check_chain_at(
        v: &LoxoneCloudVerifier,
        leaf: &str,
        intermediates: &[&str],
        secs: u64,
    ) -> std::result::Result<(), rustls::Error> {
        let dialled = ServerName::try_from("192.168.1.5").unwrap();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs));
        let intermediates: Vec<_> = intermediates.iter().map(|pem| der(pem)).collect();
        v.verify_server_cert(&der(leaf), &intermediates, &dialled, &[], now)
            .map(|_| ())
    }

    fn check_at(
        v: &LoxoneCloudVerifier,
        leaf: &str,
        secs: u64,
    ) -> std::result::Result<(), rustls::Error> {
        check_chain_at(v, leaf, &[], secs)
    }

    fn check(v: &LoxoneCloudVerifier, leaf: &str) -> std::result::Result<(), rustls::Error> {
        check_at(v, leaf, VALID)
    }

    fn expired(result: std::result::Result<(), rustls::Error>) -> bool {
        matches!(result, Err(ref e) if is_expiry(e))
    }

    #[test]
    fn loxone_cloud_is_the_default() {
        assert_eq!(
            TlsMode::default(),
            TlsMode::LoxoneCloud(LoxoneCloudOptions::default())
        );
        assert_eq!(
            LoxoneCloudOptions::default().expired,
            ExpiredCertificates::Reject
        );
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
                TlsContext::new(TlsMode::LoxoneCloud(
                    LoxoneCloudOptions::default().with_serial(bad)
                ))
                .is_err()
            );
        }
        let ctx = TlsContext::new(TlsMode::LoxoneCloud(
            LoxoneCloudOptions::default()
                .with_serial("504f94a0b1c2")
                .with_known_spki([9; 32]),
        ))
        .unwrap();
        assert_eq!(ctx.serial().as_deref(), Some("504F94A0B1C2"));
        assert_eq!(ctx.known_spki(), Some([9; 32]));
    }

    #[test]
    fn every_valid_certificate_records_its_key() {
        let c = cloud(None, None, ExpiredCertificates::Reject);
        check(&c.verifier, LOXONE_LEAF_PEM).unwrap();
        assert_eq!(*c.known_key.lock().unwrap(), Some(key_of(LOXONE_LEAF_PEM)));
        // A renewal with a new key replaces it.
        check_chain_at(
            &c.verifier,
            VIA_SHORT_INTERMEDIATE_PEM,
            &[SHORT_INTERMEDIATE_PEM],
            VALID,
        )
        .unwrap();
        assert_eq!(
            *c.known_key.lock().unwrap(),
            Some(key_of(VIA_SHORT_INTERMEDIATE_PEM))
        );
        // A refused certificate records nothing.
        assert!(check(&c.verifier, OTHER_SERIAL_LEAF_PEM).is_err());
        assert_eq!(
            *c.known_key.lock().unwrap(),
            Some(key_of(VIA_SHORT_INTERMEDIATE_PEM))
        );
    }

    #[test]
    fn an_expired_certificate_is_refused_by_default_even_with_the_known_key() {
        let c = cloud(None, Some(LOXONE_LEAF_PEM), ExpiredCertificates::Reject);
        assert!(expired(check_at(&c.verifier, LOXONE_LEAF_PEM, ALL_EXPIRED)));
    }

    #[test]
    fn an_expired_certificate_with_the_known_key_is_accepted() {
        let c = cloud(
            Some("504F94A0B1C2"),
            Some(LOXONE_LEAF_PEM),
            ExpiredCertificates::KnownKey,
        );
        check_at(&c.verifier, LOXONE_LEAF_PEM, ALL_EXPIRED).expect("known key");
        assert_eq!(*c.known_key.lock().unwrap(), Some(key_of(LOXONE_LEAF_PEM)));
    }

    #[test]
    fn an_expired_certificate_with_another_key_is_refused() {
        for policy in [
            ExpiredCertificates::KnownKey,
            ExpiredCertificates::KnownKeyOrFirstContact,
        ] {
            let c = cloud(None, Some(LOXONE_LEAF_PEM), policy);
            // Same serial, valid chain, another key.
            assert!(
                expired(check_chain_at(
                    &c.verifier,
                    VIA_SHORT_INTERMEDIATE_PEM,
                    &[SHORT_INTERMEDIATE_PEM],
                    ALL_SHORT_EXPIRED,
                )),
                "{policy:?}"
            );
            assert_eq!(*c.known_key.lock().unwrap(), Some(key_of(LOXONE_LEAF_PEM)));
        }
    }

    #[test]
    fn without_a_known_key_only_first_contact_accepts_an_expired_certificate() {
        let c = cloud(None, None, ExpiredCertificates::KnownKey);
        assert!(expired(check_at(&c.verifier, LOXONE_LEAF_PEM, ALL_EXPIRED)));
        assert_eq!(*c.known_key.lock().unwrap(), None);
        assert_eq!(*c.serial.lock().unwrap(), None);

        let c = cloud(None, None, ExpiredCertificates::KnownKeyOrFirstContact);
        check_at(&c.verifier, LOXONE_LEAF_PEM, ALL_EXPIRED).expect("first contact");
        assert_eq!(*c.known_key.lock().unwrap(), Some(key_of(LOXONE_LEAF_PEM)));
        assert_eq!(c.serial.lock().unwrap().as_deref(), Some("504F94A0B1C2"));
        // Once learned, only that key.
        assert!(expired(check_chain_at(
            &c.verifier,
            VIA_SHORT_INTERMEDIATE_PEM,
            &[SHORT_INTERMEDIATE_PEM],
            ALL_SHORT_EXPIRED,
        )));
        check_at(&c.verifier, LOXONE_LEAF_PEM, ALL_EXPIRED).expect("the learned key again");
    }

    #[test]
    fn an_expired_intermediate_is_tolerated_like_an_expired_leaf() {
        let known = Some(VIA_SHORT_INTERMEDIATE_PEM);
        for secs in [INTERMEDIATE_EXPIRED, ALL_SHORT_EXPIRED] {
            let strict = cloud(None, known, ExpiredCertificates::Reject);
            assert!(
                expired(check_chain_at(
                    &strict.verifier,
                    VIA_SHORT_INTERMEDIATE_PEM,
                    &[SHORT_INTERMEDIATE_PEM],
                    secs,
                )),
                "{secs}"
            );
            let lenient = cloud(None, known, ExpiredCertificates::KnownKey);
            check_chain_at(
                &lenient.verifier,
                VIA_SHORT_INTERMEDIATE_PEM,
                &[SHORT_INTERMEDIATE_PEM],
                secs,
            )
            .unwrap_or_else(|e| panic!("{secs}: {e}"));
        }
    }

    /// Expiry is the only thing tolerated: everything else still decides.
    #[test]
    fn expired_certificates_still_need_chain_serial_and_validity_start() {
        let c = cloud(
            Some("504F94A0B1C2"),
            Some(OTHER_SERIAL_LEAF_PEM),
            ExpiredCertificates::KnownKeyOrFirstContact,
        );
        // Wrong serial, even with its key "known".
        assert!(check_at(&c.verifier, OTHER_SERIAL_LEAF_PEM, ALL_EXPIRED).is_err());

        for (leaf, known) in [
            // Self-signed, no path to the root.
            (LEAF_PEM, LEAF_PEM),
            // Chains to the root, but not a Loxone Cloud name.
            (FOREIGN_LEAF_PEM, FOREIGN_LEAF_PEM),
        ] {
            let c = cloud(
                None,
                Some(known),
                ExpiredCertificates::KnownKeyOrFirstContact,
            );
            assert!(check_at(&c.verifier, leaf, ALL_EXPIRED).is_err());
            let c = cloud(None, None, ExpiredCertificates::KnownKeyOrFirstContact);
            assert!(check_at(&c.verifier, leaf, ALL_EXPIRED).is_err());
            assert_eq!(*c.known_key.lock().unwrap(), None);
        }

        // A leaf whose intermediate is missing has no chain at any moment.
        let c = cloud(
            None,
            Some(VIA_SHORT_INTERMEDIATE_PEM),
            ExpiredCertificates::KnownKey,
        );
        assert!(check_at(&c.verifier, VIA_SHORT_INTERMEDIATE_PEM, ALL_SHORT_EXPIRED).is_err());

        // Not yet valid is no expiry.
        let c = cloud(
            None,
            Some(LOXONE_LEAF_PEM),
            ExpiredCertificates::KnownKeyOrFirstContact,
        );
        let early = check_at(&c.verifier, LOXONE_LEAF_PEM, BEFORE_ISSUE);
        assert!(early.is_err() && !expired(early));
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
