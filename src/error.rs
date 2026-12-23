//! Error types for the Loxone WebSocket client.

use thiserror::Error;

/// Result alias for crate operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced by `loxwebsocket`.
///
/// Non-exhaustive: new Miniserver refusals get variants of their own when the
/// supervisor has to react to them differently.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("HTTP error: {0}")]
    Http(String),

    #[error("HTTP status {status}: {message}")]
    HttpStatus { status: u16, message: String },

    #[error("WebSocket error: {0}")]
    WebSocket(String),

    #[error("TLS error: {0}")]
    Tls(String),

    /// The certificate presented (or announced via `jdev/sys/getcertificate`)
    /// does not match the pinned `SubjectPublicKeyInfo` fingerprint.
    #[error("certificate pin mismatch: expected SPKI {expected}, got {actual}")]
    TlsPinMismatch {
        /// Hex-encoded SHA-256 of the pinned SPKI.
        expected: String,
        /// Hex-encoded SHA-256 of the SPKI actually presented.
        actual: String,
    },

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("encryption error: {0}")]
    Crypto(String),

    #[error("JSON error: {0}")]
    Json(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("connection closed: {0}")]
    Closed(String),

    /// The Miniserver closed the WebSocket before the session was up, with
    /// the close code it gave. 4003 (login block), 4007 (update) and 4008 (no
    /// event slots) earn the long backoff, as they do on a running session.
    #[error("the Miniserver closed the connection during the handshake: {} ({code:?})", crate::client::describe_close_code(*code))]
    ClosedByMiniserver { code: Option<u16> },

    /// The Miniserver refused the user name or password (`getjwt` answered 401,
    /// or 403 for a user locked after failed logins). After a session has run,
    /// the client keeps retrying, but only at the long backoff: retrying every
    /// few seconds is what gets a user locked out.
    #[error("the Miniserver rejected the user name or password (LL status {code}{})", login_hint(*code))]
    CredentialsRejected { code: u16 },

    /// The password is right, but user management requires it to be changed
    /// before it may be used again (401 with reason `pwdChangeRequired`, since
    /// firmware 17.3). Only a person can do that, so the client stops.
    #[error("the Miniserver requires a password change for this user before it logs in")]
    PasswordChangeRequired,

    /// [`ConnectConfig::admin_access`] is on, but the Miniserver issued a token
    /// without the Config right, which the user then does not have. Only a
    /// person can change that, so the client stops.
    ///
    /// [`ConnectConfig::admin_access`]: crate::ConnectConfig::admin_access
    #[error(
        "admin access was requested, but this Miniserver user has no right to Loxone Config; give the user admin rights, log in as another user, or turn admin access off"
    )]
    AdminAccessDenied,

    /// The user has Multi-Factor Authentication switched on (since firmware
    /// 17.2): a token needs a login code from email (460–466), or a
    /// password-only login was refused (467). This client cannot enter codes,
    /// so it stops; run it with a user without Multi-Factor Authentication.
    #[error("the Miniserver requires a login code for this user (LL status {code}{})", mfa_hint(*code))]
    MfaRequired { code: u16 },

    /// The URL is `http://`, which [`ConnectConfig::allow_plaintext`] does not
    /// permit.
    ///
    /// [`ConnectConfig::allow_plaintext`]: crate::ConnectConfig::allow_plaintext
    #[error(
        "plain http:// is not allowed; use https:// (Gen2 Miniserver) or set allow_plaintext for a Miniserver without TLS"
    )]
    PlaintextNotAllowed,

    #[error("reconnect failed after {attempts} attempts")]
    ReconnectExhausted { attempts: u32 },

    /// All 31 event slots of the Miniserver are taken; live status updates are
    /// unavailable until another client disconnects. Warrants a long backoff
    /// rather than an immediate retry.
    #[error("Miniserver has no free event slots")]
    NoEventSlots,

    /// The Miniserver is already serving as many concurrent connections as it
    /// can (`LL` status 901). Transient and unrelated to the token, so the
    /// client backs off instead of re-authenticating.
    #[error("Miniserver has reached its connection limit")]
    TooManyConnections,

    /// The user this client authenticates as has been disabled on the
    /// Miniserver (`LL` status 423, close code 4006). Only an administrator
    /// can undo that, so reconnecting cannot help.
    #[error("the Miniserver has disabled this user")]
    UserDisabled,

    /// The Miniserver reports this connection as remote while the client was
    /// configured for local-only operation. Retrying cannot change that.
    #[error("connection is not local")]
    NotLocal,

    /// A [`LoxHandler`] callback unwound. The panic is absorbed so the IO task
    /// survives long enough to shut down cleanly, but the client stops: the
    /// handler's own state is in doubt from that point, and reconnecting would
    /// only feed the same bug.
    ///
    /// [`LoxHandler`]: crate::LoxHandler
    #[error("the event handler panicked")]
    HandlerPanic,

    #[error("client stopped")]
    Stopped,

    #[error("invalid UUID: {0}")]
    InvalidUuid(String),

    /// There is no live session to put a fire-and-forget control on.
    ///
    /// Only the writer task of a running session drains the command channel,
    /// so queueing a control between two sessions would park the caller for the
    /// whole reconnect delay — up to
    /// [`long_backoff_secs`](crate::ConnectConfig::long_backoff_secs) — and
    /// then send a value that is minutes stale. Refusing immediately lets the
    /// caller decide.
    #[error("not connected")]
    NotConnected,

    /// The command channel is full: the writer is not draining it as fast as
    /// controls arrive. Only [`LoxClient::try_send_control`] reports this;
    /// [`LoxClient::send_control`] waits for room instead.
    ///
    /// [`LoxClient::try_send_control`]: crate::LoxClient::try_send_control
    /// [`LoxClient::send_control`]: crate::LoxClient::send_control
    #[error("command channel is full")]
    Backpressure,

    #[error("command channel closed")]
    ChannelClosed,
}

impl Error {
    pub(crate) fn protocol(msg: impl Into<String>) -> Self {
        Self::Protocol(msg.into())
    }

    pub(crate) fn auth(msg: impl Into<String>) -> Self {
        Self::Auth(msg.into())
    }

    pub(crate) fn crypto(msg: impl Into<String>) -> Self {
        Self::Crypto(msg.into())
    }

    pub(crate) fn ws(msg: impl Into<String>) -> Self {
        Self::WebSocket(msg.into())
    }

    pub(crate) fn http(msg: impl Into<String>) -> Self {
        Self::Http(msg.into())
    }

    pub(crate) fn json(msg: impl Into<String>) -> Self {
        Self::Json(msg.into())
    }

    /// Whether no amount of reconnecting can change this condition.
    ///
    /// The supervisor gives up and reports [`ClientEvent::Closed`] instead of
    /// entering a retry loop that is guaranteed to fail.
    ///
    /// [`ClientEvent::Closed`]: crate::ClientEvent::Closed
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::NotLocal
                | Self::PlaintextNotAllowed
                | Self::UserDisabled
                | Self::HandlerPanic
                | Self::PasswordChangeRequired
                | Self::AdminAccessDenied
                | Self::MfaRequired { .. }
        ) || matches!(self, Self::ClosedByMiniserver { code: Some(4006) })
    }

    /// Whether this condition needs minutes rather than seconds to clear.
    ///
    /// The capacity limits say the Miniserver is full; retrying at the normal
    /// connect delay only adds to the load that caused them. A rejected
    /// password retried every few seconds locks the user out.
    pub fn needs_long_backoff(&self) -> bool {
        match self {
            Self::NoEventSlots | Self::TooManyConnections | Self::CredentialsRejected { .. } => {
                true
            }
            Self::ClosedByMiniserver { code } => {
                crate::client::reconnect::backoff_for_close(*code)
                    == crate::client::reconnect::Backoff::Long
            }
            _ => false,
        }
    }

    /// Prefix the message with the handshake step that produced it.
    ///
    /// Variants the supervisor dispatches on pass through unchanged — folding
    /// them into [`Error::Auth`] would cost the classification that decides
    /// between a retry, a long backoff and giving up.
    pub(crate) fn in_step(self, step: &str) -> Self {
        if self.is_terminal()
            || self.needs_long_backoff()
            || matches!(self, Self::ClosedByMiniserver { .. })
        {
            return self;
        }
        Self::Auth(format!("{step}: {self}"))
    }
}

fn login_hint(code: u16) -> &'static str {
    match code {
        403 => " — the user is locked after failed logins, or may not have the rights asked for",
        _ => "",
    }
}

fn mfa_hint(code: u16) -> &'static str {
    match code {
        460 => " — a login code was sent by email",
        461 => " — the login code email could not be sent",
        462 => " — the user has no email address for the login code",
        463 => " — wrong login code",
        464 => " — the login code expired",
        465 => " — the login code was replaced by a newer one",
        466 => " — code entry is locked after too many wrong codes",
        467 => " — password-only logins are refused, a token is needed",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_refusals_get_the_reaction_they_need() {
        let rejected = Error::CredentialsRejected { code: 401 };
        assert!(rejected.needs_long_backoff() && !rejected.is_terminal());
        assert!(Error::PasswordChangeRequired.is_terminal());
        assert!(Error::AdminAccessDenied.is_terminal());
        assert!(Error::MfaRequired { code: 460 }.is_terminal());
        assert!(
            Error::MfaRequired { code: 460 }
                .to_string()
                .contains("email")
        );
        // The step prefix must not swallow the variant.
        assert!(matches!(
            rejected.in_step("getjwt"),
            Error::CredentialsRejected { code: 401 }
        ));
    }

    #[test]
    fn handshake_close_codes_drive_the_backoff() {
        let closed = |code| Error::ClosedByMiniserver { code: Some(code) };
        for code in [4003, 4007, 4008] {
            assert!(closed(code).needs_long_backoff(), "{code}");
        }
        assert!(closed(4006).is_terminal());
        assert!(!closed(1000).needs_long_backoff() && !closed(1000).is_terminal());
        assert!(matches!(
            closed(4004).in_step("authwithtoken"),
            Error::ClosedByMiniserver { code: Some(4004) }
        ));
        assert!(closed(4003).to_string().contains("too many failed login"));
    }

    /// Both describe the state of one caller's attempt, not of the connection.
    /// Classifying either as terminal would let a control refused during a
    /// reconnect end the client.
    #[test]
    fn a_refused_control_says_nothing_about_the_connection() {
        for e in [Error::NotConnected, Error::Backpressure] {
            assert!(!e.is_terminal(), "{e}");
            assert!(!e.needs_long_backoff(), "{e}");
        }
    }
}
