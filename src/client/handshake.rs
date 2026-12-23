//! Loxone handshake, run sequentially on the already-split halves.
//!
//! Splitting happens before this point, so the frame parser's buffer stays with
//! the reader for the whole connection. Until the handshake is done there is no
//! writer task yet, which is why request/response here is a plain
//! send-then-read rather than a correlated queue.

use crate::auth::flow::RIGHT_CONFIG;
use crate::auth::token::Rights;
use crate::auth::{
    CMD_ENABLE_UPDATES, CMD_GET_KEY, CMD_KEY_EXCHANGE, LxToken, REASON_PWD_CHANGE_REQUIRED,
    apply_valid_until, build_acquire_token_cmd, build_token_hash, cmd_auth_with_token, cmd_getkey2,
    cmd_kill_token, ll_status_error, ll_status_invalidates_token, needs_full_encryption,
    parse_json, parse_token_response, payload_ll_reason, payload_ll_status, require_ll_ok,
    token_request_refusal,
};
use crate::client::ConnectConfig;
use crate::client::connect::{AbortableRead, WsWriteHalf};
use crate::client::frames::MessageReader;
use crate::client::handler::{HandlerGuard, LoxHandler};
use crate::client::pending::cmd_label;
use crate::client::reader::{dispatch_event, parse_close_code};
use crate::client::reconnect::terminal_close;
use crate::client::state::SharedState;
use crate::crypto::{CMD_ENCRYPT, CMD_FULL_ENCRYPT, SaltState, SessionKeys};
use crate::error::{Error, Result};
use crate::proto::{MessageType, WsBinHdr, parse_header};
use bytes::Bytes;
use fastwebsockets::{Frame, OpCode, Payload, WebSocketWrite};
use tokio::time::{Duration, timeout};
use tracing::{debug, warn};

/// A token with less remaining lifetime than this is replaced instead of reused.
const TOKEN_MIN_REMAINING_SECS: i64 = 300;

/// Event tables tolerated between a handshake command and its answer.
///
/// Together with the per-frame timeout this bounds the interleaving loop: the
/// timeout guarantees progress, this guarantees the progress goes somewhere.
/// The realistic worst case is the four table types arriving once each, so the
/// budget only has to rule out a Miniserver that never answers at all.
const MAX_INTERLEAVED_FRAMES: usize = 64;

/// Sequential request/response over the split halves.
pub(crate) struct Handshake<'a, H> {
    pub read: &'a mut MessageReader<AbortableRead>,
    pub write: &'a mut WebSocketWrite<WsWriteHalf>,
    pub keys: &'a SessionKeys,
    pub salt: &'a mut SaltState,
    pub cfg: &'a ConnectConfig,
    /// Only used for event tables that overtake a handshake answer; see
    /// [`Handshake::read_payload`].
    pub handler: &'a mut HandlerGuard<H>,
}

impl<H> std::fmt::Debug for Handshake<'_, H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handshake").finish_non_exhaustive()
    }
}

impl<H: LoxHandler> Handshake<'_, H> {
    fn command_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.command_timeout_secs)
    }

    /// `jdev/sys/keyexchange/{base64}` — raw Base64, never URI-encoded.
    pub async fn key_exchange(&mut self, session_b64: &str) -> Result<()> {
        self.exchange(session_b64)
            .await
            .map_err(|e| e.in_step("keyexchange"))
    }

    async fn exchange(&mut self, session_b64: &str) -> Result<()> {
        self.send_text(&format!("{CMD_KEY_EXCHANGE}{session_b64}"))
            .await?;
        let resp = self.read_payload(self.command_timeout()).await?;
        let root = parse_json(&resp)?;
        require_ll_ok(&root)?;
        debug!("session key accepted");
        Ok(())
    }

    /// Authenticate the connection, reusing the in-memory token when possible.
    pub async fn authenticate(&mut self, shared: &SharedState) -> Result<()> {
        let existing = shared.token();
        if !existing.is_empty() {
            if existing.seconds_to_expire() < TOKEN_MIN_REMAINING_SECS {
                // Not killed first: the Miniserver closes the WebSocket on a
                // killtoken, which would end this handshake before the new
                // token is acquired, and a token this close to its end is gone
                // within minutes anyway.
                debug!("token too close to expiry, replacing it");
                let token = self.acquire_token().await?;
                shared.set_token(token);
                return Ok(());
            }
            match self.reuse_token(&existing).await? {
                // The user lost the rights since. A new token settles whether
                // that is final, where the old one would only keep failing.
                Some(token) if self.lacks_admin_access(&token) => {
                    warn!("the token no longer has the Config right, acquiring a new one");
                    shared.clear_token();
                }
                Some(token) => {
                    shared.set_token(token);
                    debug!("authenticated with the existing token");
                    return Ok(());
                }
                // `reuse_token` has already logged which step refused it and why.
                None => shared.clear_token(),
            }
        }
        let token = self.acquire_token().await?;
        shared.set_token(token);
        Ok(())
    }

    /// Subscribe to live status updates.
    pub async fn enable_updates(&mut self) -> Result<()> {
        let resp = self.request(CMD_ENABLE_UPDATES).await?;
        // The answer is the current update counter, not an LL envelope on every
        // firmware, so only an explicit error status is treated as failure.
        if let Some(code) = payload_ll_status(&resp)
            && code != "200"
        {
            return Err(ll_status_error(&code).in_step("enablebinstatusupdate"));
        }
        Ok(())
    }

    /// Authenticate the connection with the stored token.
    ///
    /// `Ok(None)` means the Miniserver refused the token and a fresh one has to
    /// be acquired; `Err` means the exchange itself failed and the session
    /// should be discarded.
    ///
    /// There is deliberately no `checktoken` ahead of the `authwithtoken`. It
    /// reads like a cheap way to find out whether the token is still good, but
    /// the protocol document does not list it in the authentication flow —
    /// "Authenticating using tokens" is `getkey` followed by `authwithtoken`,
    /// full stop. `checktoken` is documented separately, as a way to verify a
    /// token *without renewing it*, and firmware refuses it with `400 Bad
    /// request` on a connection that has not authenticated yet. Asking anyway
    /// cost a live token, and a full `getjwt`, on every single reconnect.
    async fn reuse_token(&mut self, token: &LxToken) -> Result<Option<LxToken>> {
        let key_resp = self
            .request(CMD_GET_KEY)
            .await
            .map_err(|e| e.in_step("getkey"))?;
        let hash = build_token_hash(&key_resp, token).map_err(|e| e.in_step("getkey"))?;

        let auth = self
            .request(&cmd_auth_with_token(&hash, &self.cfg.username))
            .await
            .map_err(|e| e.in_step("authwithtoken"))?;
        match classify(&auth) {
            LlOutcome::Ok => {
                let mut token = token.clone();
                apply_valid_until(&mut token, &auth).map_err(|e| e.in_step("authwithtoken"))?;
                Ok(Some(token))
            }
            LlOutcome::TokenRejected(code) => Ok(refused("authwithtoken", &code)),
            LlOutcome::Failed(e) => Err(e.in_step("authwithtoken")),
        }
    }

    /// Acquire a fresh token with user name and password.
    async fn acquire_token(&mut self) -> Result<LxToken> {
        let getkey2 = self
            .request(&cmd_getkey2(&self.cfg.username))
            .await
            .map_err(|e| e.in_step("getkey2"))?;
        let (cmd, alg) = build_acquire_token_cmd(
            &getkey2,
            &self.cfg.username,
            &self.cfg.password,
            self.cfg.requested_rights(),
            &self.cfg.effective_client_uuid(),
            &self.cfg.client_info,
        )
        .map_err(|e| e.in_step("getkey2"))?;
        debug!(
            alg = alg.as_str(),
            rights = %Rights(Some(self.cfg.requested_rights())),
            command = cmd_label(&cmd),
            "requesting token"
        );
        let resp = self
            .request(&cmd)
            .await
            .map_err(|e| e.in_step(cmd_label(&cmd)))?;
        if let Some(refusal) = token_request_refusal(&resp) {
            return Err(refusal);
        }
        let token = parse_token_response(&resp, alg)?;
        if token.token.is_empty() {
            return Err(Error::auth("acquire_token: empty token"));
        }
        debug!(
            rights = %Rights(token.rights),
            expires_in_secs = token.seconds_to_expire(),
            "token acquired"
        );
        if self.lacks_admin_access(&token) {
            if let Err(e) = self.kill_token(&token).await {
                debug!("unused token not confirmed as killed: {e}");
            }
            return Err(Error::AdminAccessDenied);
        }
        Ok(token)
    }

    /// Whether the token falls short of [`ConnectConfig::admin_access`]. A
    /// Miniserver that reports no rights gets the benefit of the doubt.
    fn lacks_admin_access(&self, token: &LxToken) -> bool {
        self.cfg.admin_access && token.rights.is_some_and(|r| r & RIGHT_CONFIG == 0)
    }

    /// Invalidate a token this session is not going to use; it would stay
    /// valid for weeks. The Miniserver may close the connection in answer.
    async fn kill_token(&mut self, token: &LxToken) -> Result<()> {
        let key_resp = self.request(CMD_GET_KEY).await?;
        let hash = build_token_hash(&key_resp, token)?;
        self.request(&cmd_kill_token(&hash, &self.cfg.username))
            .await
            .map(drop)
    }

    /// Encrypted request/response with the configured command timeout.
    ///
    /// Commands whose answer carries a token go as `fenc`, and their answer is
    /// decrypted here; see [`needs_full_encryption`].
    async fn request(&mut self, cmd: &str) -> Result<Bytes> {
        let full = needs_full_encryption(cmd);
        let prefix = if full { CMD_FULL_ENCRYPT } else { CMD_ENCRYPT };
        let encrypted = self.salt.encrypt_as(self.keys, cmd, prefix)?;
        self.send_text(&encrypted).await?;
        let resp = self.read_payload(self.command_timeout()).await?;
        let resp = if full {
            Bytes::from(self.keys.open_full_response(&resp)?)
        } else {
            resp
        };
        if tracing::enabled!(tracing::Level::TRACE) {
            // Never log LL.value: getkey2/getvisusalt carry the user key + salt.
            tracing::trace!(
                command = cmd_label(cmd),
                code = payload_ll_status(&resp).as_deref().unwrap_or("?"),
                bytes = resp.len(),
                "handshake response"
            );
        }
        Ok(resp)
    }

    async fn send_text(&mut self, text: &str) -> Result<()> {
        let frame = Frame::new(true, OpCode::Text, None, Payload::Borrowed(text.as_bytes()));
        self.write
            .write_frame(frame)
            .await
            .map_err(|e| Error::ws(e.to_string()))
    }

    /// Read the next text answer: the 8-byte header frame plus its payload.
    ///
    /// Everything that is not a type-0 answer is passed over. Event tables are
    /// forwarded to the handler rather than dropped: `enablebinstatusupdate`
    /// makes the Miniserver start pushing, and on some firmwares the first
    /// tables arrive before the acknowledgement does. Those tables are the
    /// current state of every control, so losing them would leave the caller
    /// with stale values until each one next changes on its own.
    ///
    /// The handler therefore sees a handful of events before
    /// [`ClientEvent::Connected`]; that is documented on [`LoxHandler`].
    ///
    /// [`ClientEvent::Connected`]: crate::ClientEvent::Connected
    async fn read_payload(&mut self, wait: Duration) -> Result<Bytes> {
        for _ in 0..MAX_INTERLEAVED_FRAMES {
            let hdr = self.read_header(wait).await?;
            if hdr.is_estimated() {
                // An exact header for the same message follows.
                continue;
            }
            if hdr.identifier == MessageType::OutOfService as u8 {
                return Err(Error::Closed("out of service".into()));
            }
            let payload = if hdr.payload_len() == 0 {
                Bytes::new()
            } else {
                self.read_frame_bytes(wait).await?
            };
            if hdr.identifier == MessageType::Text as u8 {
                self.handler.guard_or_fail("on_raw_payload", |h| {
                    h.on_raw_payload(hdr.identifier, &payload)
                })?;
                return Ok(payload);
            }
            let dispatched = self.handler.guard_or_fail("event dispatch", |h| {
                h.on_raw_payload(hdr.identifier, &payload);
                dispatch_event(hdr.identifier, &payload, h)
            })?;
            if !dispatched {
                debug!(
                    identifier = hdr.identifier,
                    "ignoring non-event message while waiting for a handshake answer"
                );
            }
        }
        Err(Error::protocol(
            "no handshake answer within the interleaved frame budget",
        ))
    }

    async fn read_header(&mut self, wait: Duration) -> Result<WsBinHdr> {
        let bytes = self.read_frame_bytes(wait).await?;
        parse_header(&bytes)?.ok_or_else(|| {
            Error::protocol(format!("expected 8-byte header, got {} bytes", bytes.len()))
        })
    }

    async fn read_frame_bytes(&mut self, wait: Duration) -> Result<Bytes> {
        // Loxone never sends WebSocket pings — the Python reference disables
        // autoping on purpose — and a close during the handshake ends the
        // session anyway, so the obligated-send channel stays empty here.
        let mut no_reply = |_frame: Frame<'_>| async { Ok::<(), Error>(()) };
        let frame = timeout(wait, self.read.read_frame(&mut no_reply))
            .await
            .map_err(|_| Error::Timeout("handshake response".into()))?
            .map_err(|e| Error::ws(e.to_string()))?;
        if frame.opcode == OpCode::Close {
            let code = parse_close_code(&frame.payload);
            return Err(terminal_close(code).unwrap_or(Error::ClosedByMiniserver { code }));
        }
        Ok(Bytes::copy_from_slice(&frame.payload))
    }
}

enum LlOutcome {
    Ok,
    /// Refused with a status a fresh token can get past; carries the code so
    /// the log can name it.
    TokenRejected(String),
    Failed(Error),
}

fn classify(payload: &[u8]) -> LlOutcome {
    match payload_ll_status(payload) {
        Some(code) if code == "200" => LlOutcome::Ok,
        // The token stays valid while a password change is pending; every
        // login with it is refused until then, and so would a new one be.
        Some(code)
            if code == "401"
                && payload_ll_reason(payload).as_deref() == Some(REASON_PWD_CHANGE_REQUIRED) =>
        {
            LlOutcome::Failed(Error::PasswordChangeRequired)
        }
        Some(code) if ll_status_invalidates_token(&code) => LlOutcome::TokenRejected(code),
        Some(code) => LlOutcome::Failed(ll_status_error(&code)),
        None => LlOutcome::Failed(Error::protocol("response is not an LL envelope")),
    }
}

/// Report a refused token and answer `reuse_token` with "acquire a fresh one".
///
/// Worth a `warn` rather than a `debug`: on a healthy connection this happens
/// at most once per token lifetime, and if it starts happening on every
/// reconnect it is the first sign that the fresh authentication behind it is
/// papering over something.
fn refused(step: &str, code: &str) -> Option<LxToken> {
    warn!("{step} refused the stored token with LL status {code}, acquiring a new one");
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pending_password_change_keeps_the_token_and_stops() {
        assert!(matches!(
            classify(br#"{"LL":{"code":"401","reason":"pwdChangeRequired"}}"#),
            LlOutcome::Failed(Error::PasswordChangeRequired)
        ));
        // 478: invalidated by a password, rights or MFA change — a fresh login
        // is the way out.
        assert!(matches!(
            classify(br#"{"LL":{"code":"478"}}"#),
            LlOutcome::TokenRejected(_)
        ));
    }

    #[test]
    fn status_classification_drives_the_token_policy() {
        assert!(matches!(
            classify(br#"{"LL":{"code":"200","value":{}}}"#),
            LlOutcome::Ok
        ));
        for code in ["401", "403"] {
            let body = format!(r#"{{"LL":{{"code":"{code}"}}}}"#);
            assert!(
                matches!(classify(body.as_bytes()), LlOutcome::TokenRejected(ref got) if got == code),
                "{code} should invalidate the token"
            );
        }
        for code in ["500", "503"] {
            let body = format!(r#"{{"LL":{{"code":"{code}"}}}}"#);
            assert!(
                matches!(classify(body.as_bytes()), LlOutcome::Failed(_)),
                "{code} should not invalidate the token"
            );
        }
        assert!(matches!(classify(b"garbage"), LlOutcome::Failed(_)));
    }

    /// A `checktoken` refused with 901 must keep the token: the Miniserver is
    /// out of connection slots, which says nothing about the credential, and
    /// re-authenticating would need the very connection it just refused.
    #[test]
    fn the_connection_limit_does_not_cost_the_token() {
        let refused = classify(br#"{"LL":{"code":"901"}}"#);
        assert!(matches!(
            refused,
            LlOutcome::Failed(Error::TooManyConnections)
        ));
    }

    /// A Miniserver that has just restarted answers `checktoken` with 400
    /// instead of 401. Classifying that as an ordinary failure kept the dead
    /// token, so every following reconnect presented it again and got the same
    /// 400 — a loop only a process restart broke out of.
    #[test]
    fn a_restarted_miniserver_still_costs_the_token() {
        assert!(matches!(
            classify(br#"{"LL":{"code":"400"}}"#),
            LlOutcome::TokenRejected(ref code) if code == "400"
        ));
    }
}
