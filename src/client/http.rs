//! Cold-path HTTP requests over the shared hyper / tokio-rustls stack.
//!
//! Only a handful of `GET`s ever go through here — the public key, the
//! certificate chain and the reachability probe — but they must not pull in a
//! second HTTP client or a second rustls crypto provider, so they reuse the
//! [`TlsContext`] that also backs the WebSocket connection.
//!
//! [`HttpClient::get`] opens the same path to applications that need a file
//! from the Miniserver, such as `data/LoxAPP3.json`, so they need no HTTP
//! client of their own either. It stays a single-request client on purpose:
//! no redirects, no pooling, a hard size cap on every answer.

use crate::auth::ll_status_code;
use crate::client::connect::Endpoints;
use crate::client::tls::{TlsContext, spki_sha256_from_pem_chain};
use crate::crypto::normalize_public_key_pem;
use crate::error::{Error, Result};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, LengthLimitError, Limited};
use hyper::Request;
use hyper::header::{AUTHORIZATION, HOST, LOCATION};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use sonic_rs::{JsonValueTrait, Value};
use tokio::net::TcpStream;
use tokio::time::Duration;
use tracing::debug;

pub const CMD_GET_PUBLIC_KEY: &str = "jdev/sys/getPublicKey";
pub const CMD_GET_CERTIFICATE: &str = "jdev/sys/getcertificate";
pub const CMD_API_KEY: &str = "jdev/cfg/apiKey";
pub const CMD_API: &str = "jdev/cfg/api";

pub const TIMEOUT_SECS: u64 = 30;
/// Reachability probes must fail fast; they gate the reconnect loop.
pub const REACHABILITY_TIMEOUT_SECS: u64 = 3;
/// Size cap for the JSON answers the client fetches itself (public key,
/// certificate chain, API info). Each is a few KiB at most.
pub const MAX_LL_BYTES: usize = 1 << 20;

/// Miniserver facts from `jdev/cfg/apiKey` and `jdev/cfg/api`.
///
/// Every field is optional: which attributes are present depends on the
/// firmware generation (`local` exists since 12.1, `httpsStatus` only on
/// second-generation Miniservers).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiInfo {
    /// Serial number / MAC address, e.g. `504F94A0B1C2`.
    pub snr: Option<String>,
    /// Firmware version, e.g. `15.2.11.4`.
    pub version: Option<String>,
    /// `1` = TLS available, `2` = certificate present but expired.
    pub https_status: Option<u8>,
    /// Whether the Miniserver considers this connection local.
    pub local: Option<bool>,
    /// Whether one of the 31 live-update slots is still free.
    pub has_event_slots: Option<bool>,
}

impl ApiInfo {
    /// Take every field this instance is still missing from `other`.
    pub fn fill_from(&mut self, other: ApiInfo) {
        self.snr = self.snr.take().or(other.snr);
        self.version = self.version.take().or(other.version);
        self.https_status = self.https_status.or(other.https_status);
        self.local = self.local.or(other.local);
        self.has_event_slots = self.has_event_slots.or(other.has_event_slots);
    }

    fn from_value(v: &Value) -> Self {
        Self {
            snr: string_field(v, "snr"),
            version: string_field(v, "version"),
            https_status: u8_field(v, "httpsStatus"),
            local: bool_field(v, "local"),
            has_event_slots: bool_field(v, "hasEventSlots"),
        }
    }
}

/// Issues the cold-path `GET`s against one Miniserver.
///
/// Holds no connection pool: every request opens a fresh connection, but the
/// TLS configuration behind [`TlsContext`] is built once and shared.
#[derive(Debug, Clone)]
pub struct HttpClient {
    host: String,
    port: u16,
    use_tls: bool,
    authority: String,
    tls: TlsContext,
}

impl HttpClient {
    /// The TLS settings and learned state (pin, serial) this client uses.
    pub fn tls(&self) -> &TlsContext {
        &self.tls
    }

    /// Bind the cold-path client to `endpoints` using `tls` for HTTPS.
    pub fn new(endpoints: &Endpoints, tls: TlsContext) -> Self {
        let default_port = if endpoints.use_tls { 443 } else { 80 };
        let authority = if endpoints.port == default_port {
            endpoints.host.clone()
        } else {
            format!("{}:{}", endpoints.host, endpoints.port)
        };
        Self {
            host: endpoints.host.clone(),
            port: endpoints.port,
            use_tls: endpoints.use_tls,
            authority,
            tls,
        }
    }

    /// Fetch and normalize the Miniserver RSA public key.
    ///
    /// Sent without credentials: the endpoint needs none, and over plain
    /// `http` Basic Auth would hand the user's password to anyone on the LAN
    /// before the encrypted token login even starts.
    pub async fn get_public_key(&self) -> Result<String> {
        let body = self.get_ll(CMD_GET_PUBLIC_KEY, None, TIMEOUT_SECS).await?;
        let root = parse_json(&body)?;
        let ll = root
            .get("LL")
            .ok_or_else(|| Error::protocol("getPublicKey missing LL"))?;
        let public_key = ll
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::protocol("getPublicKey missing LL.value"))?;
        if public_key.is_empty() {
            return Err(Error::protocol("public key is empty"));
        }
        Ok(normalize_public_key_pem(public_key))
    }

    /// Fetch the PEM certificate chain from `jdev/sys/getcertificate`.
    ///
    /// Sent without credentials, like [`HttpClient::get_public_key`]: in
    /// [`crate::client::TlsMode::PinOnFirstUse`] this runs before the pin
    /// exists, so a man in the middle would otherwise receive the password.
    pub async fn get_certificate(&self) -> Result<String> {
        let body = self.get_ll(CMD_GET_CERTIFICATE, None, TIMEOUT_SECS).await?;
        let root = parse_json(&body)?;
        let chain = root
            .get("LL")
            .and_then(|ll| ll.get("value"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::protocol("getcertificate missing LL.value"))?;
        if !chain.contains("BEGIN CERTIFICATE") {
            return Err(Error::protocol("getcertificate returned no PEM block"));
        }
        Ok(chain.to_string())
    }

    /// Learn or confirm the SPKI pin from `jdev/sys/getcertificate`.
    ///
    /// Returns [`Error::TlsPinMismatch`] when the announced leaf key differs
    /// from an already enforced pin. Note that in [`crate::client::TlsMode::PinOnFirstUse`]
    /// this request itself may run over the very connection whose certificate
    /// is being pinned — see the [TLS module docs](crate::client::tls) for the
    /// resulting trust-on-first-use caveat.
    pub async fn bootstrap_pin(&self) -> Result<[u8; 32]> {
        let pem = self.get_certificate().await?;
        let spki = spki_sha256_from_pem_chain(&pem)?;
        self.tls.adopt_spki(spki)?;
        Ok(spki)
    }

    /// Reachability probe: merged `jdev/cfg/apiKey` and `jdev/cfg/api`.
    ///
    /// `apiKey` is the authoritative source for `snr`, `version`,
    /// `httpsStatus` and `local`; `hasEventSlots` is only documented for
    /// `api`. Both endpoints are optional individually — the probe only fails
    /// when neither answers, which is the actual "unreachable" signal.
    pub async fn api_info(&self) -> Result<ApiInfo> {
        let key = self.fetch_api_info(CMD_API_KEY).await;
        let api = self.fetch_api_info(CMD_API).await;

        match (key, api) {
            (Ok(mut info), Ok(extra)) => {
                info.fill_from(extra);
                Ok(info)
            }
            (Ok(info), Err(e)) => {
                debug!("{CMD_API} unavailable: {e}");
                Ok(info)
            }
            (Err(e), Ok(info)) => {
                debug!("{CMD_API_KEY} unavailable: {e}");
                Ok(info)
            }
            (Err(e), Err(_)) => Err(e),
        }
    }

    async fn fetch_api_info(&self, path: &str) -> Result<ApiInfo> {
        let body = self.get_ll(path, None, REACHABILITY_TIMEOUT_SECS).await?;
        parse_api_info(&body)
    }

    async fn get_ll(
        &self,
        path: &str,
        credentials: Option<(&str, &str)>,
        timeout_secs: u64,
    ) -> Result<Bytes> {
        self.get(
            path,
            credentials,
            Duration::from_secs(timeout_secs),
            MAX_LL_BYTES,
        )
        .await
    }

    /// One-time key from `jdev/sys/getkey`, for hashing a token into a
    /// single request's `autht` parameter.
    ///
    /// Every call returns a fresh key, and the Miniserver accepts a hash made
    /// from it exactly once, so a hash read off the wire cannot be replayed.
    pub async fn get_key(&self) -> Result<String> {
        let body = self
            .get_ll(crate::auth::flow::CMD_GET_KEY, None, TIMEOUT_SECS)
            .await?;
        let root = parse_json(&body)?;
        let key = root
            .get("LL")
            .and_then(|ll| ll.get("value"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::protocol("getkey missing LL.value"))?;
        if key.is_empty() {
            return Err(Error::protocol("getkey returned an empty key"));
        }
        Ok(key.to_string())
    }

    /// One `GET /{path}` against the Miniserver, returning the response body.
    ///
    /// For files the built-in requests do not cover, such as
    /// `data/LoxAPP3.json`. Runs over the same [`TlsContext`] as the
    /// WebSocket, so a pinned certificate guards this request too. A leading
    /// `/` on `path` is optional.
    ///
    /// - `credentials` are sent as HTTP Basic Auth, which over plain `http` is
    ///   readable by anyone on the network path. Prefer `https` with a pinned
    ///   certificate whenever credentials are involved.
    /// - `timeout` covers the whole request: connect, TLS handshake, headers
    ///   and body.
    /// - Reading stops with [`Error::Http`] once the body exceeds `max_bytes`.
    /// - Any status other than `2xx` is an [`Error::HttpStatus`]. Redirects are
    ///   **not** followed; a `3xx` error names its `Location` instead.
    pub async fn get(
        &self,
        path: &str,
        credentials: Option<(&str, &str)>,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<Bytes> {
        let path = path.trim_start_matches('/');
        // Messages name the path without its query: that is where an `autht`
        // hash travels, and it has no business in a log line.
        let shown = path.split('?').next().unwrap_or(path);
        let response = tokio::time::timeout(timeout, self.get_inner(path, credentials, max_bytes))
            .await
            .map_err(|_| Error::Timeout(format!("HTTP GET /{shown}")))??;
        match response.status {
            200..=299 => Ok(response.body),
            status @ 300..=399 => Err(Error::HttpStatus {
                status,
                message: match response.location {
                    Some(to) => {
                        format!("GET /{shown} redirects to {to} (redirects are not followed)")
                    }
                    None => format!("GET /{shown} redirects (redirects are not followed)"),
                },
            }),
            status => Err(Error::HttpStatus {
                status,
                message: format!("GET /{shown}"),
            }),
        }
    }

    async fn get_inner(
        &self,
        path: &str,
        credentials: Option<(&str, &str)>,
        max_bytes: usize,
    ) -> Result<RawResponse> {
        let addr = format!("{}:{}", self.host, self.port);
        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|e| Error::http(format!("TCP connect {addr}: {e}")))?;
        tcp.set_nodelay(true).ok();

        let io: Box<dyn Transport> = if self.use_tls {
            let server_name = ServerName::try_from(self.host.clone())
                .map_err(|e| Error::Tls(format!("invalid server name: {e}")))?;
            let tls = self
                .tls
                .connector()
                .connect(server_name, tcp)
                .await
                .map_err(|e| Error::Tls(format!("TLS handshake: {e}")))?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| Error::http(e.to_string()))?;
        let driver = tokio::spawn(conn);

        // Path-only request-target: absolute-form makes Miniserver HTTP stacks
        // answer 400.
        let mut builder = Request::builder()
            .method("GET")
            .uri(format!("/{path}"))
            .header(HOST, &self.authority);
        if let Some((username, password)) = credentials {
            builder = builder.header(AUTHORIZATION, basic_auth(username, password));
        }
        let req = builder
            .body(Empty::<Bytes>::new())
            .map_err(|e| Error::http(e.to_string()))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| Error::http(e.to_string()))?;
        let status = resp.status().as_u16();
        let location = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = Limited::new(resp.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|e| {
                if e.is::<LengthLimitError>() {
                    let shown = path.split('?').next().unwrap_or(path);
                    Error::http(format!("GET /{shown}: response exceeds {max_bytes} bytes"))
                } else {
                    Error::http(e.to_string())
                }
            })?
            .to_bytes();
        drop(sender);
        driver.abort();
        Ok(RawResponse {
            status,
            location,
            body,
        })
    }
}

struct RawResponse {
    status: u16,
    location: Option<String>,
    body: Bytes,
}

trait Transport: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Transport for T {}

/// LL status of an error envelope the Miniserver served with HTTP 200.
///
/// The filesystem and app endpoints answer a refusal with status 200 and a
/// body like `{"LL":{"Code":"403"}}`, `{"LL":{"code":403}}` or
/// `<LL Code="403" …/>`, so the HTTP status alone does not tell a file from a
/// refusal. Works on raw bytes: such bodies can sit next to invalid UTF-8.
/// Returns `None` for anything that is not an LL envelope, or one saying 200.
pub(crate) fn ll_error_code(body: &[u8]) -> Option<u16> {
    // Envelopes are tiny; a large body is content, whatever it starts with.
    if body.len() > 4096 {
        return None;
    }
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let start = body.iter().position(|b| !b.is_ascii_whitespace())?;
    let body = &body[start..];
    let rest = match body.first()? {
        b'{' => after(body, b"\"LL\"")?,
        b'<' => after(body, b"<LL")?,
        _ => return None,
    };
    let value = after(rest, b"Code").or_else(|| after(rest, b"code"))?;
    let digits: Vec<u8> = value
        .iter()
        .skip_while(|b| matches!(b, b'"' | b'\'' | b':' | b'=' | b' '))
        .take_while(|b| b.is_ascii_digit())
        .copied()
        .collect();
    let code: u16 = std::str::from_utf8(&digits).ok()?.parse().ok()?;
    (code != 200).then_some(code)
}

/// The bytes after the first occurrence of `needle`.
fn after<'a>(haystack: &'a [u8], needle: &[u8]) -> Option<&'a [u8]> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|at| &haystack[at + needle.len()..])
}

fn basic_auth(username: &str, password: &str) -> String {
    format!("Basic {}", B64.encode(format!("{username}:{password}")))
}

fn parse_json(payload: &[u8]) -> Result<Value> {
    sonic_rs::from_slice(payload).map_err(|e| Error::json(e.to_string()))
}

/// Parse an `apiKey` / `api` response into [`ApiInfo`].
///
/// `LL.value` is an object on some firmwares and a JSON-ish *string* on
/// others, the latter frequently using single quotes. Both are accepted; a
/// non-`200` status code is not, so callers can distinguish an unreachable
/// Miniserver from a malformed answer.
pub fn parse_api_info(payload: &[u8]) -> Result<ApiInfo> {
    let root = parse_json(payload)?;
    let ll = root
        .get("LL")
        .ok_or_else(|| Error::protocol("api response missing LL"))?;
    match ll_status_code(ll) {
        Some(code) if code != "200" => {
            return Err(Error::protocol(format!("api response LL status {code}")));
        }
        _ => {}
    }
    let value = ll
        .get("value")
        .ok_or_else(|| Error::protocol("api response missing LL.value"))?;

    match value.as_str() {
        Some(raw) => Ok(ApiInfo::from_value(&parse_relaxed_object(raw)?)),
        None if value.is_object() => Ok(ApiInfo::from_value(value)),
        None => Err(Error::protocol("api response LL.value is not an object")),
    }
}

/// Parse an object that may use single instead of double quotes.
fn parse_relaxed_object(raw: &str) -> Result<Value> {
    if let Ok(v) = sonic_rs::from_str::<Value>(raw)
        && v.is_object()
    {
        return Ok(v);
    }
    let normalized = raw.replace('\'', "\"");
    let v: Value =
        sonic_rs::from_str(&normalized).map_err(|e| Error::json(format!("LL.value: {e}")))?;
    if !v.is_object() {
        return Err(Error::protocol("LL.value string is not an object"));
    }
    Ok(v)
}

fn string_field(v: &Value, key: &str) -> Option<String> {
    let field = v.get(key)?;
    field
        .as_str()
        .map(str::to_string)
        .or_else(|| field.as_u64().map(|n| n.to_string()))
        .filter(|s| !s.is_empty())
}

fn u8_field(v: &Value, key: &str) -> Option<u8> {
    let field = v.get(key)?;
    field
        .as_u64()
        .or_else(|| field.as_str().and_then(|s| s.trim().parse().ok()))
        .and_then(|n| u8::try_from(n).ok())
}

fn bool_field(v: &Value, key: &str) -> Option<bool> {
    let field = v.get(key)?;
    if let Some(b) = field.as_bool() {
        return Some(b);
    }
    if let Some(n) = field.as_u64() {
        return Some(n != 0);
    }
    match field.as_str()?.trim() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_as_object() {
        let body = br#"{"LL":{"control":"dev/cfg/apiKey","value":{"snr":"504F94A0B1C2",
            "version":"15.2.11.4","httpsStatus":1,"local":true},"Code":"200"}}"#;
        let info = parse_api_info(body).unwrap();
        assert_eq!(info.snr.as_deref(), Some("504F94A0B1C2"));
        assert_eq!(info.version.as_deref(), Some("15.2.11.4"));
        assert_eq!(info.https_status, Some(1));
        assert_eq!(info.local, Some(true));
        assert_eq!(info.has_event_slots, None);
    }

    #[test]
    fn value_as_single_quoted_string() {
        let body = br#"{"LL":{"control":"dev/cfg/apiKey","value":"{'snr':'504F94A0B1C2','version':'15.2.11.4','key':'313233','httpsStatus':2,'local':false}","Code":"200"}}"#;
        let info = parse_api_info(body).unwrap();
        assert_eq!(info.snr.as_deref(), Some("504F94A0B1C2"));
        assert_eq!(info.version.as_deref(), Some("15.2.11.4"));
        assert_eq!(info.https_status, Some(2));
        assert_eq!(info.local, Some(false));
    }

    #[test]
    fn value_as_double_quoted_string() {
        let body =
            br#"{"LL":{"value":"{\"snr\":\"504F94A0B1C2\",\"hasEventSlots\":true}","code":"200"}}"#;
        let info = parse_api_info(body).unwrap();
        assert_eq!(info.snr.as_deref(), Some("504F94A0B1C2"));
        assert_eq!(info.has_event_slots, Some(true));
        assert_eq!(info.version, None);
    }

    #[test]
    fn missing_fields_stay_none() {
        let body = br#"{"LL":{"value":"{'snr':'504F94A0B1C2'}","Code":"200"}}"#;
        let info = parse_api_info(body).unwrap();
        assert_eq!(
            info,
            ApiInfo {
                snr: Some("504F94A0B1C2".into()),
                ..ApiInfo::default()
            }
        );
    }

    #[test]
    fn string_and_numeric_encodings_of_flags() {
        let body = br#"{"LL":{"value":"{'httpsStatus':'1','local':'true','hasEventSlots':0}","Code":"200"}}"#;
        let info = parse_api_info(body).unwrap();
        assert_eq!(info.https_status, Some(1));
        assert_eq!(info.local, Some(true));
        assert_eq!(info.has_event_slots, Some(false));
    }

    #[test]
    fn malformed_responses_are_errors() {
        assert!(parse_api_info(br#"{"LL":{"Code":"200"}}"#).is_err());
        assert!(parse_api_info(br#"{"LL":{"value":"nonsense","Code":"200"}}"#).is_err());
        assert!(parse_api_info(br#"{"LL":{"value":{},"Code":"401"}}"#).is_err());
        assert!(parse_api_info(b"not json").is_err());
    }

    #[test]
    fn api_fills_only_the_gaps() {
        let mut key = parse_api_info(
            br#"{"LL":{"value":"{'snr':'AA','version':'15.0','local':true}","Code":"200"}}"#,
        )
        .unwrap();
        let api = parse_api_info(
            br#"{"LL":{"value":"{'snr':'BB','hasEventSlots':false}","Code":"200"}}"#,
        )
        .unwrap();
        key.fill_from(api);
        assert_eq!(key.snr.as_deref(), Some("AA"));
        assert_eq!(key.has_event_slots, Some(false));
        assert_eq!(key.local, Some(true));
    }

    #[test]
    fn ll_errors_behind_http_200_are_recognised() {
        // The three shapes loxInFlux and loxMqttRelay have met in the field.
        assert_eq!(
            ll_error_code(br#"{"LL":{"Code":"403","value":"denied"}}"#),
            Some(403)
        );
        assert_eq!(
            ll_error_code(br#"{"LL":{"code":403,"value":"denied"}}"#),
            Some(403)
        );
        assert_eq!(
            ll_error_code(br#"<?xml version="1.0"?><LL Code="403" value="denied"/>"#),
            Some(403)
        );
        assert_eq!(
            ll_error_code(br#"{"LL":{"control":"dev/fsget","Code":"403"}}"#),
            Some(403)
        );
        // Around invalid UTF-8, with BOM and leading whitespace.
        assert_eq!(
            ll_error_code(b"\xef\xbb\xbf \n<LL Code=\"401\" value=\"\xff\xfe\"/>"),
            Some(401)
        );
    }

    #[test]
    fn content_is_not_mistaken_for_an_ll_error() {
        assert_eq!(
            ll_error_code(br#"{"LL":{"Code":"200","value":"ok"}}"#),
            None
        );
        assert_eq!(
            ll_error_code(b"d      0 Dec 05 12:22 .\r\n- 430360 sps_0283.zip"),
            None
        );
        assert_eq!(ll_error_code(b"PK\x03\x04\x14\x00"), None);
        assert_eq!(
            ll_error_code(br#"{"lastModified":"2026-12-05","msInfo":{}}"#),
            None
        );
        assert_eq!(
            ll_error_code(b"<?xml version=\"1.0\"?><ControlList/>"),
            None
        );
        let mut big = br#"{"LL":{"Code":"403"}}"#.to_vec();
        big.resize(8192, b' ');
        assert_eq!(ll_error_code(&big), None);
    }

    #[test]
    fn basic_auth_header() {
        assert_eq!(basic_auth("admin", "secret"), "Basic YWRtaW46c2VjcmV0");
    }
}
