//! High-level `LoxClient` façade.

mod connect;
mod frames;
mod handler;
mod handshake;
pub mod http;
mod io;
mod keepalive;
mod pending;
mod reader;
pub(crate) mod reconnect;
mod refresh;
mod state;
pub mod tls;
mod visu;
mod writer;

pub use connect::Endpoints;
pub use handler::{ChannelHandler, ClientEvent, LoxHandler, OwnedEvent};
pub use http::{ApiInfo, HttpClient};
pub use keepalive::{
    COMMAND_TIMEOUT_SECS, CONNECT_DELAY_SECS, KEEP_ALIVE_PERIOD_SECS, LONG_BACKOFF_SECS,
    MAX_MISSED_KEEPALIVES, PRODUCTIVE_SESSION_SECS, READ_IDLE_TIMEOUT_SECS,
    SHUTDOWN_JOIN_TIMEOUT_SECS, TOKEN_REFRESH_DEFAULT_SECONDS, TOKEN_REFRESH_MIN_DELAY_SECS,
    TOKEN_REFRESH_SECONDS_BEFORE_EXPIRY,
};
pub use pending::{CONTROL_KEY_SCAN_LIMIT, CONTROL_VALUE_LIMIT, extract_ll_control};
pub use reconnect::describe_close_code;
pub use tls::{ExpiredCertificates, LoxoneCloudOptions, TlsContext, TlsMode};

use crate::auth::flow::{CMD_GET_KEY, RIGHT_CONFIG};
use crate::auth::store::token_binding;
use crate::auth::token::{Redacted, Rights};
use crate::auth::{
    DEFAULT_CLIENT_INFO, TokenPermission, TokenStore, build_token_hash, cmd_check_token,
    payload_ll_status,
};
use crate::error::{Error, Result};
use crate::metrics::{ConnState, LoxMetrics};
use bytes::Bytes;
use io::{IoCommand, run_supervisor};
use sonic_rs::JsonValueTrait;

/// Path of the structure file, see [`LoxClient::structure_file`].
pub const STRUCTURE_FILE: &str = "data/LoxAPP3.json";
/// Command answering the structure file's version stamp.
pub const CMD_STRUCTURE_VERSION: &str = "jdev/sps/LoxAPPversion3";
#[cfg(feature = "config")]
const CONFIG_LISTING_PATH: &str = "dev/fslist/prog/";
#[cfg(feature = "config")]
const MAX_LISTING_BYTES: usize = 1 << 20;
/// Upper bound for the packed configuration download; real ones are well under
/// a megabyte, the unpacked XML a few.
#[cfg(feature = "config")]
const MAX_CONFIG_DOWNLOAD_BYTES: usize = 64 << 20;
use state::SharedState;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Duration, timeout};
use tracing::debug;

/// Default depth of the façade → writer command channel.
pub const COMMAND_CHANNEL_DEPTH: usize = 32;

/// Default ceiling on commands in flight at once.
pub const MAX_PENDING_COMMANDS: usize = 32;

/// Connection / client configuration.
///
/// The `Debug` implementation redacts the password.
#[derive(Clone)]
pub struct ConnectConfig {
    /// Base URL of the Miniserver, e.g. `https://192.168.1.5`, or a bare host,
    /// which means `https://`. A `http://` URL needs
    /// [`allow_plaintext`](Self::allow_plaintext).
    pub loxone_url: String,
    pub username: String,
    pub password: String,
    /// Certificate verification policy for HTTPS / WSS. Defaults to
    /// [`TlsMode::LoxoneCloud`] learning the serial, which verifies a Gen2
    /// Miniserver reached by IP without trusting anything on first use.
    pub tls: TlsMode,
    /// Permit a `http://` URL: WebSocket and HTTP without TLS. `false` by
    /// default, and refused with [`Error::PlaintextNotAllowed`].
    ///
    /// Only for Miniservers without TLS (Generation 1). The login stays
    /// encrypted at the application layer, but everything else on the
    /// connection, the configuration download included, can be read on the
    /// network path.
    pub allow_plaintext: bool,
    /// Send `enablebinstatusupdate` after auth.
    pub receive_updates: bool,
    /// Abort instead of reconnecting when the Miniserver reports the connection
    /// as remote. Only meaningful for installations that must never traverse
    /// Loxone's cloud relay.
    pub local_only: bool,
    /// `0` = unlimited reconnect attempts.
    pub max_reconnect_attempts: u32,
    /// Identifies this client to the Miniserver, which lists a user's tokens by
    /// it. `None` — the default — derives one from `loxone_url`, `username`
    /// and `client_info` (see [`Self::effective_client_uuid`]); set it to keep
    /// a UUID of your own, in the format `098802e1-02b4-603c-ffffeee000d80cfd`.
    pub client_uuid: Option<String>,
    /// Describes this client in the Miniserver's token list. Give every
    /// application its own; it also feeds the derived UUID.
    pub client_info: String,
    /// Lifespan class of the acquired token; [`TokenPermission::App`] by default.
    pub token_permission: TokenPermission,
    /// Ask for a token with the right to Loxone Config. `false` by default.
    ///
    /// Turn it on for what administers the Miniserver rather than uses it,
    /// chiefly [`LoxClient::config_xml`]; controls, status updates and the
    /// structure file do not need it. It takes a user with admin rights:
    /// without them the login fails with [`Error::AdminAccessDenied`], rather
    /// than a request much later.
    ///
    /// The Miniserver adds the Admin and system-level web service rights to
    /// such a token, and it keeps them for as long as it lives. That is worth
    /// knowing before putting it into a [`token_store`](Self::token_store).
    pub admin_access: bool,
    pub keepalive_secs: u64,
    pub connect_delay_secs: u64,
    /// Delay after a close code that will not clear within seconds (no free
    /// event slots, firmware update, login block).
    pub long_backoff_secs: u64,
    /// How long a command or file request waits for its answer before it
    /// fails with [`Error::Timeout`]. Should the answer still come, it is
    /// recognised by its echo and dropped rather than handed to the next
    /// caller; only an answer that could belong to either ends the session,
    /// which then reconnects.
    pub command_timeout_secs: u64,
    /// Reader idle window. Must exceed `keepalive_secs`; the window is widened
    /// automatically for the payload length a message header announces.
    pub read_idle_timeout_secs: u64,
    /// Unanswered keepalives tolerated before the session is discarded.
    pub max_missed_keepalives: u32,
    /// Ceiling on pipelined commands; further `send_command` calls fail fast.
    pub max_pending_commands: usize,
    /// Depth of the queue between the façade and the writer task.
    ///
    /// The writer encrypts every command individually, so a burst that arrives
    /// faster than that fills the queue: one inbound message fanning out into
    /// dozens of controls is enough. Raise this if
    /// [`LoxClient::try_send_control`] reports [`Error::Backpressure`] on an
    /// otherwise healthy connection.
    pub command_channel_depth: usize,
    /// Where to keep the token between process runs. `None` — the default —
    /// means a fresh token is acquired on every start.
    ///
    /// See [`TokenStore`] for what a store is and is not good for, and
    /// [`FileTokenStore`](crate::FileTokenStore) for the one this crate ships.
    pub token_store: Option<Arc<dyn TokenStore>>,
    /// Send `killtoken` during [`LoxClient::stop`], invalidating the token on
    /// the Miniserver. Defaults to `true`, which keeps its token storage clean
    /// as the protocol document recommends.
    ///
    /// Turn it off to let a [`token_store`](Self::token_store) survive a
    /// graceful restart; the token then stays valid until it expires, whether
    /// or not this client comes back.
    pub kill_token_on_stop: bool,
}

impl std::fmt::Debug for ConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectConfig")
            .field("loxone_url", &self.loxone_url)
            .field("username", &self.username)
            .field("password", &Redacted(self.password.len()))
            .field("tls", &self.tls)
            .field("allow_plaintext", &self.allow_plaintext)
            .field("receive_updates", &self.receive_updates)
            .field("local_only", &self.local_only)
            .field("max_reconnect_attempts", &self.max_reconnect_attempts)
            .field("client_uuid", &self.client_uuid)
            .field("client_info", &self.client_info)
            .field("token_permission", &self.token_permission)
            .field("admin_access", &self.admin_access)
            .field("keepalive_secs", &self.keepalive_secs)
            .field("connect_delay_secs", &self.connect_delay_secs)
            .field("long_backoff_secs", &self.long_backoff_secs)
            .field("command_timeout_secs", &self.command_timeout_secs)
            .field("read_idle_timeout_secs", &self.read_idle_timeout_secs)
            .field("max_missed_keepalives", &self.max_missed_keepalives)
            .field("max_pending_commands", &self.max_pending_commands)
            .field("command_channel_depth", &self.command_channel_depth)
            .field("token_store", &self.token_store)
            .field("kill_token_on_stop", &self.kill_token_on_stop)
            .finish()
    }
}

impl ConnectConfig {
    /// Configuration with library defaults: TLS, verified with
    /// [`TlsMode::LoxoneCloud`].
    pub fn new(
        loxone_url: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            loxone_url: loxone_url.into(),
            username: username.into(),
            password: password.into(),
            tls: TlsMode::default(),
            allow_plaintext: false,
            receive_updates: true,
            local_only: false,
            max_reconnect_attempts: 0,
            client_uuid: None,
            client_info: DEFAULT_CLIENT_INFO.to_string(),
            token_permission: TokenPermission::default(),
            admin_access: false,
            keepalive_secs: KEEP_ALIVE_PERIOD_SECS,
            connect_delay_secs: CONNECT_DELAY_SECS,
            long_backoff_secs: LONG_BACKOFF_SECS,
            command_timeout_secs: COMMAND_TIMEOUT_SECS,
            read_idle_timeout_secs: READ_IDLE_TIMEOUT_SECS,
            max_missed_keepalives: MAX_MISSED_KEEPALIVES,
            max_pending_commands: MAX_PENDING_COMMANDS,
            command_channel_depth: COMMAND_CHANNEL_DEPTH,
            token_store: None,
            kill_token_on_stop: true,
        }
    }

    /// The UUID sent with `getjwt`: [`client_uuid`](Self::client_uuid) if set,
    /// otherwise one derived from `loxone_url`, `username` and `client_info`,
    /// stable across restarts.
    pub fn effective_client_uuid(&self) -> String {
        match &self.client_uuid {
            Some(uuid) => uuid.clone(),
            None => {
                crate::auth::derive_client_uuid(&self.loxone_url, &self.username, &self.client_info)
            }
        }
    }

    /// The permission bits to ask for with `getjwt`.
    pub(crate) fn requested_rights(&self) -> u32 {
        let admin = if self.admin_access { RIGHT_CONFIG } else { 0 };
        self.token_permission.id() | admin
    }

    /// Identity a stored token belongs to.
    ///
    /// Admin access is part of it, so that switching it on does not come back
    /// with a token that lacks the rights, nor switching it off with one that
    /// still has them.
    fn token_store_binding(&self) -> String {
        let mut client = self.effective_client_uuid();
        if self.admin_access {
            client.push_str("+admin");
        }
        token_binding(&self.loxone_url, &self.username, &client)
    }

    /// Keep the token in `store`, so a restart can re-use it.
    ///
    /// Convenience for setting [`token_store`](Self::token_store); pair it with
    /// `kill_token_on_stop = false` if graceful restarts should re-use the
    /// token too.
    pub fn with_token_store(mut self, store: Arc<dyn TokenStore>) -> Self {
        self.token_store = Some(store);
        self
    }
}

/// Async Loxone WebSocket client.
///
/// The handler runs on the dedicated IO task (sync zero-copy callbacks).
pub struct LoxClient<H: LoxHandler> {
    cmd_tx: mpsc::Sender<IoCommand>,
    shared: Arc<SharedState>,
    stopped: Arc<AtomicBool>,
    username: String,
    http: HttpClient,
    /// Serializes [`LoxClient::fetch_file`]: one file in flight at a time is
    /// what lets the reader attribute a file-shaped answer without an echo.
    file_lock: tokio::sync::Mutex<()>,
    /// `None` once [`LoxClient::stop`] has taken it, which is how [`Drop`]
    /// tells an already-stopped client from a dropped one.
    join: Option<JoinHandle<()>>,
    _handler: PhantomData<H>,
}

impl<H: LoxHandler> std::fmt::Debug for LoxClient<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoxClient")
            .field("state", &self.state())
            .field("stopped", &self.stopped.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl<H: LoxHandler> LoxClient<H> {
    /// Connect, authenticate, and start the IO supervisor.
    ///
    /// Waits until the initial key-exchange + token auth succeeds. Lifecycle
    /// events are also delivered via [`LoxHandler::on_event`].
    pub async fn connect(cfg: ConnectConfig, handler: H) -> Result<Self> {
        let shared = match &cfg.token_store {
            Some(store) => {
                let shared =
                    SharedState::with_token_store(Arc::clone(store), cfg.token_store_binding());
                // Before the handshake, so it can authenticate with whatever an
                // earlier run left behind instead of acquiring a new token.
                shared.restore_token();
                shared
            }
            None => SharedState::new(),
        };
        let stopped = Arc::new(AtomicBool::new(false));
        // `mpsc::channel` panics on zero, and a zero-depth queue would be a
        // configuration mistake rather than a request to drop everything.
        let (cmd_tx, cmd_rx) = mpsc::channel(cfg.command_channel_depth.max(1));
        let (ready_tx, ready_rx) = oneshot::channel();
        let username = cfg.username.clone();
        // Built here rather than in the supervisor so the HttpClient handed
        // out by `http()` shares the session's TlsContext and certificate pin.
        let setup = Endpoints::from_loxone_url(&cfg.loxone_url)
            .and_then(|endpoints| {
                if endpoints.use_tls || cfg.allow_plaintext {
                    Ok(endpoints)
                } else {
                    Err(Error::PlaintextNotAllowed)
                }
            })
            .and_then(|endpoints| TlsContext::new(cfg.tls.clone()).map(|tls| (endpoints, tls)));
        let http = setup
            .as_ref()
            .ok()
            .map(|(endpoints, tls)| HttpClient::new(endpoints, tls.clone()));

        let shared_task = Arc::clone(&shared);
        let stopped_task = Arc::clone(&stopped);
        let supervisor_tx = cmd_tx.clone();
        let join = tokio::spawn(async move {
            run_supervisor(
                cfg,
                setup,
                handler,
                supervisor_tx,
                cmd_rx,
                shared_task,
                stopped_task,
                Some(ready_tx),
            )
            .await;
        });

        match (ready_rx.await, http) {
            (Ok(Ok(())), Some(http)) => Ok(Self {
                cmd_tx,
                shared,
                stopped,
                username,
                http,
                file_lock: tokio::sync::Mutex::new(()),
                join: Some(join),
                _handler: PhantomData,
            }),
            // The supervisor reports ready only after a successful setup, so
            // `http` is always `Some` here; treat the impossible case as a
            // failed start rather than panicking.
            (Ok(Ok(())), None) => {
                stopped.store(true, Ordering::Relaxed);
                let _ = join.await;
                Err(Error::protocol("connection setup failed"))
            }
            (Ok(Err(e)), _) => {
                stopped.store(true, Ordering::Relaxed);
                let _ = join.await;
                Err(e)
            }
            (Err(_), _) => {
                stopped.store(true, Ordering::Relaxed);
                let _ = join.await;
                Err(Error::ws("IO task exited before ready"))
            }
        }
    }

    /// HTTP client bound to this connection's Miniserver and TLS settings.
    ///
    /// It shares the session's [`TlsContext`], so a certificate pinned for the
    /// WebSocket (or learned on first use) also guards these requests. Use
    /// [`HttpClient::get`] for files such as `data/LoxAPP3.json`.
    pub fn http(&self) -> &HttpClient {
        &self.http
    }

    /// The Miniserver's serial number, as configured in
    /// [`TlsMode::LoxoneCloud`] or learned from its certificate on the first
    /// connection. Persist a learned one and configure it next time, and not
    /// even the first connection has to take the certificate on trust.
    pub fn miniserver_serial(&self) -> Option<String> {
        self.http.tls().serial()
    }

    /// The SPKI fingerprint of the Miniserver's last certificate that passed
    /// [`TlsMode::LoxoneCloud`] in full. Persist it and configure it as
    /// [`LoxoneCloudOptions::with_known_spki`] next time, so that an expired
    /// certificate can be held against it; see [`ExpiredCertificates`].
    pub fn miniserver_spki(&self) -> Option<[u8; 32]> {
        self.http.tls().known_spki()
    }

    /// Download a file such as `data/LoxAPP3.json` over the WebSocket.
    ///
    /// The request goes out in plaintext on the authenticated session: the
    /// Miniserver does not serve files for an encrypted request, and nothing
    /// but the file name is exposed. Calls queue behind each other, since only
    /// one file can be in flight at a time. Refuses `jdev/` and `dev/` paths,
    /// which are commands rather than files — use [`Self::send_command`].
    ///
    /// The filesystem API (`dev/fslist`, `dev/fsget`) is not available over the
    /// WebSocket; see [`Self::get_with_token`] for those.
    pub async fn fetch_file(&self, path: &str) -> Result<Bytes> {
        let path = path.trim_start_matches('/');
        let command = |prefix: &str| {
            path.get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        };
        if path.is_empty() || command("jdev/") || command("dev/") {
            return Err(Error::protocol(format!(
                "fetch_file wants a file path, got {path:?}"
            )));
        }
        let _one_at_a_time = self.file_lock.lock().await;
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(IoCommand::File {
                path: path.to_string(),
                resp: tx,
            })
            .await
            .map_err(|_| Error::ChannelClosed)?;
        rx.await.map_err(|_| Error::ChannelClosed)?
    }

    /// The structure file `data/LoxAPP3.json`: every control, room and
    /// category, with the UUIDs the event tables refer to.
    pub async fn structure_file(&self) -> Result<Bytes> {
        self.fetch_file(STRUCTURE_FILE).await
    }

    /// Version stamp of the loaded structure file (`jdev/sps/LoxAPPversion3`).
    ///
    /// The same value as the structure file's `lastModified`, so comparing it
    /// against a cached copy says whether [`Self::structure_file`] needs
    /// downloading again.
    pub async fn structure_version(&self) -> Result<String> {
        let payload = self.send_command(CMD_STRUCTURE_VERSION).await?;
        let root = crate::auth::parse_json(&payload)?;
        let ll = root
            .get("LL")
            .ok_or_else(|| Error::protocol("LoxAPPversion3 answer has no LL"))?;
        if let Some(code) = crate::auth::ll_status_code(ll)
            && code != "200"
        {
            return Err(Error::protocol(format!(
                "LoxAPPversion3: Miniserver answered {code}"
            )));
        }
        ll.get("value")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| Error::protocol("LoxAPPversion3 answer has no value"))
    }

    /// `GET /{path}` over HTTP, authenticated with this session's token instead
    /// of the password.
    ///
    /// For the endpoints the WebSocket does not serve, chiefly the filesystem
    /// API (`dev/fslist/…`, `dev/fsget/…`). Each call fetches a fresh one-time
    /// key from `jdev/sys/getkey` and sends `?autht={hash}&user={user}`; the
    /// password never travels, and the token only as that hash. The hash is
    /// not bound to the path, though: over plain `http` someone on the
    /// network path can hold the request back and use the hash for a request
    /// of their own, with this user's rights. Keep the default `https`. Size cap, timeout and redirect rules are those of
    /// [`HttpClient::get`]; an LL error envelope served with HTTP 200 becomes
    /// an [`Error::HttpStatus`] carrying the LL code.
    ///
    /// On a 401 or 403 the message also names the token's rights and the
    /// firmware, because whether an endpoint accepts a token depends on both;
    /// see [`ConnectConfig::admin_access`] for a token with more rights.
    /// Asking for the firmware takes one more unauthenticated request.
    pub async fn get_with_token(
        &self,
        path: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<Bytes> {
        let token = self.shared.token();
        if token.token.is_empty() {
            return Err(Error::NotConnected);
        }
        let key = self.http.get_key().await?;
        let hash = crate::crypto::hash_token(token.hash_alg, &key, &token.token)?;
        let user = percent_encoding::utf8_percent_encode(
            &self.username,
            percent_encoding::NON_ALPHANUMERIC,
        );
        let sep = if path.contains('?') { '&' } else { '?' };
        let answer = self
            .http
            .get(
                &format!("{path}{sep}autht={hash}&user={user}"),
                None,
                timeout,
                max_bytes,
            )
            .await
            // A refusal can come back as HTTP 200 with an LL envelope; report
            // it as the status it is rather than hand it on as file content.
            .and_then(|body| http::refuse_ll_error(path, body));
        match answer {
            Err(Error::HttpStatus {
                status: status @ (401 | 403),
                message,
            }) => {
                let firmware = match self.http.api_info().await {
                    Ok(info) => info.version,
                    Err(e) => {
                        debug!("firmware version unavailable: {e}");
                        None
                    }
                };
                let no_config = token.rights.is_some_and(|r| r & RIGHT_CONFIG == 0);
                let hint = if status == 403 && no_config {
                    " — this may need the Config right, which admin_access asks for"
                } else {
                    ""
                };
                Err(Error::HttpStatus {
                    status,
                    message: format!(
                        "{message} [token rights: {}; firmware: {}]{hint}",
                        Rights(token.rights),
                        firmware.as_deref().unwrap_or("unknown")
                    ),
                })
            }
            other => other,
        }
    }

    /// The Miniserver's configuration as XML (the project the Loxone Config
    /// app deploys), downloaded and unpacked.
    ///
    /// Lists `dev/fslist/prog/`, picks the newest `sps_<version>_<timestamp>`
    /// file, fetches it with [`Self::get_with_token`] and unwraps the LoxCC
    /// container (bare, or inside the deployment zip). Returns the XML bytes
    /// unparsed: what to read out of it is the application's business.
    ///
    /// Set [`ConnectConfig::admin_access`] for this: firmware 17.3.12.11
    /// answers 403 to a token without the Config right, where 17.3.11.12 still
    /// took any.
    #[cfg(feature = "config")]
    pub async fn config_xml(&self) -> Result<Vec<u8>> {
        let listing = self
            .get_with_token(
                CONFIG_LISTING_PATH,
                Duration::from_secs(http::TIMEOUT_SECS),
                MAX_LISTING_BYTES,
            )
            .await?;
        let name = crate::config::select_newest_config(&listing)?;
        debug!(file = %name, listing_bytes = listing.len(), "newest configuration selected");
        let raw = self
            .get_with_token(
                &format!("dev/fsget/prog/{name}"),
                Duration::from_secs(crate::client::keepalive::FILE_TIMEOUT_SECS),
                MAX_CONFIG_DOWNLOAD_BYTES,
            )
            .await?;
        let xml = crate::config::unpack_config(&raw).map_err(|e| match e {
            Error::Protocol(what) => Error::Protocol(format!("{name}: {what}")),
            e => e,
        })?;
        debug!(file = %name, packed_bytes = raw.len(), xml_bytes = xml.len(), "configuration downloaded");
        Ok(xml)
    }

    /// Send an encrypted request/response command; returns the type-0 payload.
    ///
    /// Commands may be pipelined up to
    /// [`ConnectConfig::max_pending_commands`]; answers are correlated in the
    /// order the commands went out.
    pub async fn send_command(&self, cmd: &str) -> Result<Bytes> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(IoCommand::Encrypted {
                cmd: cmd.to_string(),
                resp: tx,
            })
            .await
            .map_err(|_| Error::ChannelClosed)?;
        rx.await.map_err(|_| Error::ChannelClosed)?
    }

    /// Fire-and-forget control: `jdev/sps/io/{uuid}/{value}`.
    ///
    /// The acknowledgement the Miniserver sends is consumed by an internal
    /// waiter, so it can never complete a concurrent [`Self::send_command`].
    ///
    /// Fails with [`Error::NotConnected`] rather than queueing when there is no
    /// live session; see [`Self::live`]. Waits for room in the command queue
    /// when there is one — use [`Self::try_send_control`] to be refused instead.
    pub async fn send_control(&self, uuid: &str, value: &str) -> Result<()> {
        self.require_live()?;
        self.cmd_tx
            .send(IoCommand::Control {
                uuid: uuid.to_string(),
                value: value.to_string(),
            })
            .await
            .map_err(|_| Error::ChannelClosed)
    }

    /// Fire-and-forget control that never waits for room in the queue.
    ///
    /// [`Error::Backpressure`] means the writer is not keeping up. A caller
    /// under a QoS-0 contract needs that answer now, not once the Miniserver is
    /// back: it can drop the value, coalesce it with the next one, or shed the
    /// whole burst — all of which are better than a send that resolves minutes
    /// later with a value nobody wants any more.
    pub fn try_send_control(&self, uuid: &str, value: &str) -> Result<()> {
        self.require_live()?;
        self.cmd_tx
            .try_send(IoCommand::Control {
                uuid: uuid.to_string(),
                value: value.to_string(),
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => {
                    self.shared
                        .metrics
                        .controls_rejected_backpressure
                        .fetch_add(1, Ordering::Relaxed);
                    Error::Backpressure
                }
                mpsc::error::TrySendError::Closed(_) => Error::ChannelClosed,
            })
    }

    /// Queue a visualization-password secured control (max 1 pending).
    ///
    /// Refuses with [`Error::NotConnected`] off-session, like [`Self::send_control`].
    pub async fn send_visu_control(&self, uuid: &str, value: &str, visu_pw: &str) -> Result<()> {
        self.require_live()?;
        self.cmd_tx
            .send(IoCommand::VisuControl {
                uuid: uuid.to_string(),
                value: value.to_string(),
                visu_pw: visu_pw.to_string(),
            })
            .await
            .map_err(|_| Error::ChannelClosed)
    }

    /// Whether a control sent right now would reach a writer.
    ///
    /// Racy by nature — the session can end between this call and the next
    /// send — but enough to skip work that only makes sense while connected.
    pub fn live(&self) -> bool {
        self.state() == ConnState::Connected
    }

    /// Refuse a control there is no session for, counting the refusal.
    ///
    /// Deliberately not applied to [`Self::send_command`]. That one is
    /// request/response: its caller is waiting for an answer either way, and
    /// the state can still be `Connecting` when a legitimate one goes out.
    fn require_live(&self) -> Result<()> {
        if self.live() {
            return Ok(());
        }
        self.shared
            .metrics
            .controls_rejected_offline
            .fetch_add(1, Ordering::Relaxed);
        Err(Error::NotConnected)
    }

    /// Ask the Miniserver whether the current token is still valid.
    ///
    /// Returns `false` when there is no token or the Miniserver rejects it;
    /// the token itself is never exposed.
    pub async fn check_token(&self) -> Result<bool> {
        let token = self.shared.token();
        if token.is_empty() {
            return Ok(false);
        }
        let key_resp = self.send_command(CMD_GET_KEY).await?;
        let hash = build_token_hash(&key_resp, &token)?;
        let resp = self
            .send_command(&cmd_check_token(&hash, &self.username))
            .await?;
        Ok(payload_ll_status(&resp).as_deref() == Some("200"))
    }

    /// Immutable metrics snapshot.
    pub fn metrics(&self) -> LoxMetrics {
        self.shared
            .metrics
            .snapshot(self.shared.state(), self.shared.token_valid_until())
    }

    /// What the Miniserver said about the session's token: expiry, granted
    /// rights and whether it considers the password weak. `None` before the
    /// first authentication and after the token has been discarded. The token
    /// itself is never exposed.
    pub fn token_info(&self) -> Option<crate::auth::TokenInfo> {
        self.shared.token_info()
    }

    /// Current connection state.
    pub fn state(&self) -> ConnState {
        self.shared.state()
    }

    /// Stop the supervisor and wait for the IO task to finish.
    ///
    /// The session's token is killed on the Miniserver first (best effort,
    /// short timeout), then the close frame goes out. The join is bounded by
    /// [`SHUTDOWN_JOIN_TIMEOUT_SECS`] so a wedged Miniserver cannot hang the
    /// caller.
    ///
    /// Dropping the client instead requests the same shutdown but cannot wait
    /// for it, so `stop()` is the only way to be sure the `killtoken` went out.
    pub async fn stop(mut self) -> Result<()> {
        self.stopped.store(true, Ordering::Relaxed);
        let _ = self.cmd_tx.send(IoCommand::Stop).await;
        let Some(join) = self.join.take() else {
            return Ok(());
        };
        match timeout(Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS), join).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(Error::ws(format!("IO task join: {e}"))),
            Err(_) => Err(Error::Timeout("IO task did not stop in time".into())),
        }
    }
}

/// Wind the supervisor down when the client goes away without [`LoxClient::stop`].
///
/// The supervisor holds its own clone of the command sender — it hands one to
/// the token refresher every session — so dropping the façade's copy never
/// closes the channel. Without the explicit stop below, `cmd_rx.recv()` would
/// simply never return `None` and the task would keep reconnecting, sending
/// keepalives and refreshing tokens for the rest of the process lifetime.
impl<H: LoxHandler> Drop for LoxClient<H> {
    fn drop(&mut self) {
        let Some(join) = self.join.take() else {
            // `stop()` already wound it down and waited for it.
            return;
        };
        self.stopped.store(true, Ordering::Relaxed);
        if self.cmd_tx.try_send(IoCommand::Stop).is_ok() {
            // Dropping the handle detaches the task; it finishes the graceful
            // close on its own.
            return;
        }
        // A full channel would leave only the flag, which the supervisor
        // notices at its next reconnect and not during a live session — so
        // hand the blocking send to a detached task instead.
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let cmd_tx = self.cmd_tx.clone();
                handle.spawn(async move {
                    let _ = cmd_tx.send(IoCommand::Stop).await;
                });
            }
            // No runtime to spawn on and no room to queue: aborting is the only
            // remaining way not to leak the task.
            Err(_) => join.abort(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_the_password() {
        let cfg = ConnectConfig::new("http://10.0.0.1", "admin", "hunter2");
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("hunter2"));
        assert!(rendered.contains("<redacted, 7 bytes>"));
        assert!(rendered.contains("admin"));
    }

    #[test]
    fn defaults_are_internally_consistent() {
        let cfg = ConnectConfig::new("host", "u", "p");
        assert_eq!(cfg.tls, TlsMode::LoxoneCloud(Default::default()));
        assert!(!cfg.allow_plaintext);
        assert_eq!(cfg.token_permission, TokenPermission::App);
        // A quiet but healthy connection must survive at least one keepalive
        // round trip before the reader gives up on it.
        assert!(cfg.read_idle_timeout_secs > cfg.keepalive_secs);
        assert!(cfg.long_backoff_secs > cfg.connect_delay_secs);
        assert!(cfg.max_pending_commands > 0);
        // Zero would panic `mpsc::channel`; the `.max(1)` in `connect` is a
        // backstop, not a licence for the default to be wrong.
        assert!(cfg.command_channel_depth > 0);
        assert_eq!(cfg.command_channel_depth, COMMAND_CHANNEL_DEPTH);
    }
}
