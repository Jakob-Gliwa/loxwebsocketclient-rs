//! Token acquire / auth / refresh / kill command builders and response parsing.

use crate::auth::token::LxToken;
use crate::crypto::{HashAlg, KeySalt, hash_credentials, hash_token};
use crate::error::{Error, Result};
use sonic_rs::{JsonValueTrait, Value};

/// Client description sent with `getjwt` unless the configuration names one.
pub const DEFAULT_CLIENT_INFO: &str = "loxwebsocket";

pub const CMD_GET_KEY_AND_SALT: &str = "jdev/sys/getkey2/";
pub const CMD_REQUEST_TOKEN_JWT: &str = "jdev/sys/getjwt/";
pub const CMD_GET_KEY: &str = "jdev/sys/getkey";
pub const CMD_AUTH_WITH_TOKEN: &str = "authwithtoken/";
pub const CMD_REFRESH_TOKEN_JWT: &str = "jdev/sys/refreshjwt/";
pub const CMD_CHECK_TOKEN: &str = "jdev/sys/checktoken/";
pub const CMD_KILL_TOKEN: &str = "jdev/sys/killtoken/";
pub const CMD_GET_VISUAL_PASSWD: &str = "jdev/sys/getvisusalt/";
pub const CMD_KEY_EXCHANGE: &str = "jdev/sys/keyexchange/";
pub const CMD_ENABLE_UPDATES: &str = "jdev/sps/enablebinstatusupdate";

/// Whether `cmd`'s answer carries a token and must come back encrypted.
///
/// `jdev/sys/enc/` only encrypts the command: over plain `ws://` the answer to
/// `getjwt` or `refreshjwt` would put the token on the wire in the clear, and
/// anyone listening on the LAN could log in with it. `jdev/sys/fenc/` has the
/// Miniserver encrypt the answer with the session key too.
///
/// Any spelling an application might send through `send_command` counts: the
/// `dev/` form, whose answer is XML with the token in it, a leading slash, any
/// letter case, and the deprecated `gettoken`.
pub fn needs_full_encryption(cmd: &str) -> bool {
    const TOKEN_COMMANDS: [&str; 3] = ["getjwt", "refreshjwt", "gettoken"];
    let cmd = cmd.trim_start_matches('/');
    let Some(rest) = strip_prefix_ignore_case(cmd, "jdev/sys/")
        .or_else(|| strip_prefix_ignore_case(cmd, "dev/sys/"))
    else {
        return false;
    };
    let name = rest.split('/').next().unwrap_or_default();
    TOKEN_COMMANDS.iter().any(|t| name.eq_ignore_ascii_case(t))
}

fn strip_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// Permission requested when acquiring a token.
///
/// The protocol document lists many permission bits, but only these two are
/// valid for opening a connection. The choice controls the token's lifespan:
/// `Web` tokens expire within hours, `App` tokens last weeks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum TokenPermission {
    /// Short-lived web permission (ID 2).
    Web = 2,
    /// Long-lived app permission (ID 4).
    #[default]
    App = 4,
}

impl TokenPermission {
    /// Numeric ID as it appears in the `getjwt` command.
    pub fn id(self) -> u32 {
        self as u32
    }
}

impl From<TokenPermission> for u32 {
    fn from(permission: TokenPermission) -> Self {
        permission.id()
    }
}

/// "Right to login to Loxone Config" among the permission bits, `tokenRights`
/// included; what [`ConnectConfig::admin_access`] asks for on top of the
/// [`TokenPermission`].
///
/// Measured on firmware 17.3.12.11: `dev/fslist/prog/` answers 403 to a token
/// without it, the Admin, FTP and system-level web service rights
/// notwithstanding. The Miniserver adds Admin and the web services by itself.
///
/// [`ConnectConfig::admin_access`]: crate::ConnectConfig::admin_access
pub(crate) const RIGHT_CONFIG: u32 = 0x8;

impl std::fmt::Display for TokenPermission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.id())
    }
}

/// The `reason` the Miniserver gives alongside a refusal, e.g. `pwdChangeRequired`.
pub fn ll_reason(ll: &Value) -> Option<&str> {
    ll.get("reason").and_then(|v| v.as_str())
}

/// Read LL status code accepting both `Code` and `code` casings.
pub fn ll_status_code(ll: &Value) -> Option<&str> {
    ll.get("Code")
        .and_then(|v| v.as_str())
        .or_else(|| ll.get("code").and_then(|v| v.as_str()))
}

pub fn parse_json(payload: &[u8]) -> Result<Value> {
    sonic_rs::from_slice(payload).map_err(|e| Error::json(e.to_string()))
}

/// Human-readable hint for a non-200 LL status code.
///
/// The wording follows the "Returned Error-Codes" table of the protocol
/// document; 420 only appears in its troubleshooting section.
pub fn ll_status_hint(code: &str) -> &'static str {
    match code {
        "400" => " (bad request — command must be encrypted)",
        "401" => " (credentials or token rejected, or the request failed to decrypt)",
        "403" => " (the requesting user lacks the rights for this request)",
        "404" => " (unrecognized command)",
        "420" => " (authentication timed out)",
        "423" => " (the requesting user is disabled)",
        "429" => " (too many requests in a short time)",
        "500" => " (Miniserver internal error)",
        "503" => " (Miniserver is restarting and not ready for requests)",
        "901" => " (maximum number of concurrent connections reached)",
        _ => "",
    }
}

/// Whether an LL status code means the token itself is no longer usable.
///
/// The set is defined by its complement: a refusal keeps the token only when it
/// demonstrably describes something *other* than the token — the Miniserver's
/// own state (429, 500, 503, 901) or the user's account (423). Discarding one on 901
/// would be the clearest mistake: it would throw away a valid token and then ask
/// for a replacement over the very connection the Miniserver just said it has no
/// room for.
///
/// Everything else counts, including codes this crate has no name for. A
/// Miniserver has more than one way to say "not with this token" — one coming
/// back up after a restart answers `checktoken` with 400 rather than 401 — and
/// the client cannot enumerate them all. The two mistakes are not symmetric:
/// treating a live token as dead costs one `getjwt` round trip, while treating a
/// dead one as live costs the connection for good, because every reconnect
/// presents the same token, is refused the same way, and never falls back to
/// username and password.
pub fn ll_status_invalidates_token(code: &str) -> bool {
    !matches!(code, "200" | "423" | "429" | "500" | "503" | "901")
}

/// The error a non-200 LL status maps to.
///
/// Two codes get a variant of their own because the supervisor has to react to
/// them differently from an ordinary authentication failure: 901 is transient
/// and earns the long backoff, 423 is administrative and cannot be retried.
pub fn ll_status_error(code: &str) -> Error {
    match code {
        "423" => Error::UserDisabled,
        "901" => Error::TooManyConnections,
        _ => Error::auth(format!("LL status {code}{}", ll_status_hint(code))),
    }
}

pub fn require_ll_ok(root: &Value) -> Result<&Value> {
    let ll = root
        .get("LL")
        .ok_or_else(|| Error::protocol("missing LL in response"))?;
    let code = ll_status_code(ll).unwrap_or("");
    if code != "200" {
        return Err(ll_status_error(code));
    }
    Ok(ll)
}

/// LL status code of a raw payload, without materializing the whole document
/// twice. Returns `None` if the payload is not an LL envelope.
pub fn payload_ll_status(payload: &[u8]) -> Option<String> {
    let root = parse_json(payload).ok()?;
    let ll = root.get("LL")?;
    ll_status_code(ll).map(str::to_string)
}

/// `reason` of a raw LL payload, if it carries one.
pub fn payload_ll_reason(payload: &[u8]) -> Option<String> {
    let root = parse_json(payload).ok()?;
    ll_reason(root.get("LL")?).map(str::to_string)
}

/// The reason the Miniserver gives when the password is right but has to be
/// changed before it may be used to log in (since firmware 17.3).
pub const REASON_PWD_CHANGE_REQUIRED: &str = "pwdChangeRequired";

/// The error a refused `getjwt` (a login with user name and password) maps to.
///
/// `None` for 200 and for codes that are not about the login itself; those
/// keep going through [`require_ll_ok`]. The distinction matters to the
/// supervisor: a rejected password retried every few seconds is how a user
/// gets locked out, a required password change or a login code cannot be
/// retried out of at all.
pub fn token_request_refusal(payload: &[u8]) -> Option<Error> {
    let root = parse_json(payload).ok()?;
    let ll = root.get("LL")?;
    let code: u16 = ll_status_code(ll)?.parse().ok()?;
    match code {
        401 if ll_reason(ll) == Some(REASON_PWD_CHANGE_REQUIRED) => {
            Some(Error::PasswordChangeRequired)
        }
        401 | 403 => Some(Error::CredentialsRejected { code }),
        460..=467 => Some(Error::MfaRequired { code }),
        _ => None,
    }
}

/// A client UUID of this installation, derived from where it connects, as whom
/// and under which description.
///
/// The protocol document asks for a UUID per client, "derived from your
/// device's identity information or generated automatically and stored".
/// Deriving it needs no storage and still keeps two applications apart that
/// share a Miniserver user, as long as their `client_info` differs. The format
/// is the document's: `8-4-4-16` lowercase hex.
pub fn derive_client_uuid(loxone_url: &str, username: &str, client_info: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"loxwebsocket client uuid");
    for part in [loxone_url, username, client_info] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    let h = hex::encode(&hasher.finalize()[..16]);
    format!("{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..32])
}

/// Build `getkey2/{user}` command.
pub fn cmd_getkey2(username: &str) -> String {
    format!("{CMD_GET_KEY_AND_SALT}{username}")
}

/// Build the `getjwt` command after hashing credentials.
///
/// `permission` is a [`TokenPermission`], or a bitmap holding one of them and
/// further rights. `client_info` is URL-encoded as the protocol document asks:
/// a space or a slash in it would otherwise change the shape of the command.
pub fn cmd_request_token(
    cred_hash: &str,
    username: &str,
    permission: impl Into<u32>,
    client_uuid: &str,
    client_info: &str,
) -> String {
    let info =
        percent_encoding::utf8_percent_encode(client_info, percent_encoding::NON_ALPHANUMERIC);
    format!(
        "{CMD_REQUEST_TOKEN_JWT}{cred_hash}/{username}/{}/{client_uuid}/{info}",
        permission.into()
    )
}

pub fn cmd_auth_with_token(token_hash: &str, username: &str) -> String {
    format!("{CMD_AUTH_WITH_TOKEN}{token_hash}/{username}")
}

pub fn cmd_refresh_token(token_hash: &str, username: &str) -> String {
    format!("{CMD_REFRESH_TOKEN_JWT}{token_hash}/{username}")
}

/// Build `checktoken/{tokenHash}/{user}` — validates without renewing.
pub fn cmd_check_token(token_hash: &str, username: &str) -> String {
    format!("{CMD_CHECK_TOKEN}{token_hash}/{username}")
}

/// Build `killtoken/{tokenHash}/{user}` — invalidates the token server-side.
pub fn cmd_kill_token(token_hash: &str, username: &str) -> String {
    format!("{CMD_KILL_TOKEN}{token_hash}/{username}")
}

pub fn cmd_get_visu_salt(username: &str) -> String {
    format!("{CMD_GET_VISUAL_PASSWD}{username}")
}

/// Parse getkey2 response into [`KeySalt`].
pub fn parse_key_salt(payload: &[u8]) -> Result<KeySalt> {
    let root = parse_json(payload)?;
    let ll = require_ll_ok(&root)?;
    let value = ll
        .get("value")
        .ok_or_else(|| Error::protocol("missing LL.value"))?;
    KeySalt::from_ll_value(value)
}

/// Parse getjwt / authwithtoken / refreshjwt response into token fields.
pub fn parse_token_response(payload: &[u8], hash_alg: HashAlg) -> Result<LxToken> {
    let root = parse_json(payload)?;
    let ll = require_ll_ok(&root)?;
    let value = ll
        .get("value")
        .ok_or_else(|| Error::protocol("missing LL.value in token response"))?;

    let valid_until = read_valid_until(value)?;

    let token = value
        .get("token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let mut token = LxToken::new(token, valid_until, hash_alg);
    read_token_meta(value, &mut token);
    Ok(token)
}

/// Apply refresh/auth response onto an existing token (token field optional).
pub fn apply_valid_until(token: &mut LxToken, payload: &[u8]) -> Result<()> {
    let root = parse_json(payload)?;
    let ll = require_ll_ok(&root)?;
    let value = ll
        .get("value")
        .ok_or_else(|| Error::protocol("missing LL.value"))?;
    token.valid_until = read_valid_until(value)?;
    read_token_meta(value, token);
    if let Some(new_tok) = value.get("token").and_then(|v| v.as_str())
        && !new_tok.is_empty()
    {
        token.token = new_tok.to_string();
    }
    Ok(())
}

/// `tokenRights` and `unsecurePass`, which getjwt, authwithtoken and
/// refreshjwt all answer with. A field the answer leaves out keeps its value.
fn read_token_meta(value: &Value, token: &mut LxToken) {
    if let Some(rights) = value.get("tokenRights").and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    }) {
        token.rights = u32::try_from(rights).ok();
    }
    if let Some(unsecure) = value.get("unsecurePass").and_then(|v| {
        v.as_bool()
            .or_else(|| v.as_str().map(|s| s.eq_ignore_ascii_case("true")))
    }) {
        token.unsecure_pass = Some(unsecure);
    }
}

fn read_valid_until(value: &Value) -> Result<i64> {
    value
        .get("validUntil")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_u64().map(|u| u as i64))
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .ok_or_else(|| Error::auth("missing validUntil"))
}

/// Parse `getkey` response (HMAC key hex string in LL.value).
pub fn parse_getkey_value(payload: &[u8]) -> Result<String> {
    let root = parse_json(payload)?;
    let ll = require_ll_ok(&root)?;
    ll.get("value")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| Error::protocol("missing getkey value"))
}

/// Build credential hash + getjwt command from getkey2 payload.
///
/// The hash algorithm stays dynamic because the Miniserver selects it per user
/// via the `hashAlg` field of the `getkey2` response.
pub fn build_acquire_token_cmd(
    getkey2_payload: &[u8],
    username: &str,
    password: &str,
    permission: impl Into<u32>,
    client_uuid: &str,
    client_info: &str,
) -> Result<(String, HashAlg)> {
    let ks = parse_key_salt(getkey2_payload)?;
    let cred = hash_credentials(&ks, password, username)?;
    let cmd = cmd_request_token(&cred, username, permission, client_uuid, client_info);
    Ok((cmd, ks.hash_alg))
}

pub fn build_token_hash(getkey_payload: &[u8], token: &LxToken) -> Result<String> {
    let key = parse_getkey_value(getkey_payload)?;
    hash_token(token.hash_alg, &key, &token.token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_of_a_token_command_is_fully_encrypted() {
        for cmd in [
            "jdev/sys/getjwt/hash/user/4/uuid/info",
            "dev/sys/getjwt/hash/user/4/uuid/info",
            "/jdev/sys/getjwt/hash/user/4/uuid/info",
            "JDEV/SYS/GETJWT/hash/user/4/uuid/info",
            "jdev/sys/getJwt/hash/user/4/uuid/info",
            "jdev/sys/refreshjwt/hash/user",
            "dev/sys/RefreshJWT/hash/user",
            "jdev/sys/gettoken/hash/user/4/uuid/info",
        ] {
            assert!(needs_full_encryption(cmd), "{cmd}");
        }
        for cmd in [
            "jdev/sys/getkey2/user",
            "jdev/sys/getjwtx/hash",
            "jdev/sps/io/getjwt/on",
            "jdev/sys/killtoken/hash/user",
            "authwithtoken/hash/user",
            "jdev/sys/",
            "",
        ] {
            assert!(!needs_full_encryption(cmd), "{cmd}");
        }
    }

    #[test]
    fn ll_code_casing() {
        let a: Value = sonic_rs::from_str(r#"{"Code":"200"}"#).unwrap();
        let b: Value = sonic_rs::from_str(r#"{"code":"200"}"#).unwrap();
        assert_eq!(ll_status_code(&a), Some("200"));
        assert_eq!(ll_status_code(&b), Some("200"));
    }

    #[test]
    fn token_commands_are_jwt_only() {
        let cmd = cmd_request_token(
            "abc",
            "u",
            TokenPermission::App,
            "098802e1-02b4-603c-ffffeee000d80cfd",
            DEFAULT_CLIENT_INFO,
        );
        assert!(cmd.starts_with("jdev/sys/getjwt/"));
        assert!(cmd_refresh_token("abc", "u").starts_with("jdev/sys/refreshjwt/"));
        assert!(cmd_check_token("abc", "u").starts_with("jdev/sys/checktoken/"));
        assert!(cmd_kill_token("abc", "u").starts_with("jdev/sys/killtoken/"));
    }

    #[test]
    fn permission_id_appears_in_getjwt() {
        let web = cmd_request_token("h", "u", TokenPermission::Web, "uuid", "info");
        let app = cmd_request_token("h", "u", TokenPermission::App, "uuid", "info");
        assert_eq!(web, "jdev/sys/getjwt/h/u/2/uuid/info");
        assert_eq!(app, "jdev/sys/getjwt/h/u/4/uuid/info");
        assert_eq!(TokenPermission::default(), TokenPermission::App);
    }

    #[test]
    fn parse_token_json() {
        let body = br#"{"LL":{"code":"200","value":{"token":"eyJ","validUntil":500000000}}}"#;
        let t = parse_token_response(body, HashAlg::Sha256).unwrap();
        assert_eq!(t.token, "eyJ");
        assert_eq!(t.valid_until, 500_000_000);
        assert_eq!(t.hash_alg, HashAlg::Sha256);
        assert_eq!(t.rights, None);
        assert_eq!(t.unsecure_pass, None);
    }

    #[test]
    fn token_metadata_is_read_and_updated() {
        let body = br#"{"LL":{"code":"200","value":{"token":"eyJ","validUntil":5,"tokenRights":1666,"unsecurePass":true,"key":"41"}}}"#;
        let mut t = parse_token_response(body, HashAlg::Sha256).unwrap();
        assert_eq!(t.rights, Some(1666));
        assert_eq!(t.unsecure_pass, Some(true));

        // refreshjwt after a password change: the flag flips, rights stay.
        let refresh = br#"{"LL":{"code":"200","value":{"validUntil":9,"unsecurePass":false}}}"#;
        apply_valid_until(&mut t, refresh).unwrap();
        assert_eq!(t.valid_until, 9);
        assert_eq!(t.rights, Some(1666));
        assert_eq!(t.unsecure_pass, Some(false));
    }

    #[test]
    fn derived_client_uuids_are_stable_and_distinct() {
        let a = derive_client_uuid("http://ms", "user", "loxinflux");
        assert_eq!(a, derive_client_uuid("http://ms", "user", "loxinflux"));
        assert_ne!(a, derive_client_uuid("http://ms", "user", "loxmqttrelay"));
        assert_ne!(a, derive_client_uuid("http://ms", "other", "loxinflux"));
        let parts: Vec<usize> = a.split('-').map(str::len).collect();
        assert_eq!(parts, [8, 4, 4, 16], "{a}");
        assert!(
            a.chars()
                .all(|c| c == '-' || c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn client_info_is_url_encoded() {
        let cmd = cmd_request_token("h", "u", TokenPermission::App, "uuid", "Thomas iPhone/X");
        assert_eq!(cmd, "jdev/sys/getjwt/h/u/4/uuid/Thomas%20iPhone%2FX");
    }

    #[test]
    fn login_refusals_are_classified() {
        let ll = |code: &str, extra: &str| {
            format!(r#"{{"LL":{{"control":"jdev/sys/getjwt/x","code":"{code}"{extra}}}}}"#)
        };
        assert!(token_request_refusal(ll("200", "").as_bytes()).is_none());
        assert!(matches!(
            token_request_refusal(ll("401", "").as_bytes()),
            Some(Error::CredentialsRejected { code: 401 })
        ));
        assert!(matches!(
            token_request_refusal(ll("401", r#","reason":"pwdChangeRequired""#).as_bytes()),
            Some(Error::PasswordChangeRequired)
        ));
        for code in 460..=467u16 {
            let got = token_request_refusal(
                ll(&code.to_string(), r#","value":{"otp":{"mail":"sent"}}"#).as_bytes(),
            );
            assert!(
                matches!(got, Some(Error::MfaRequired { code: c }) if c == code),
                "{code}"
            );
        }
        assert!(token_request_refusal(ll("901", "").as_bytes()).is_none());
        assert!(token_request_refusal(b"garbage").is_none());
    }

    #[test]
    fn ll_error_codes_carry_hints() {
        for code in ["400", "401", "403", "404", "420", "500", "503"] {
            let body = format!(r#"{{"LL":{{"code":"{code}"}}}}"#);
            let root: Value = sonic_rs::from_str(&body).unwrap();
            let err = require_ll_ok(&root).unwrap_err().to_string();
            assert!(err.contains(code), "{err}");
            assert!(err.contains('('), "no hint for {code}: {err}");
        }
    }

    /// 423 and 901 describe the Miniserver's own state rather than a bad
    /// request, and the supervisor reacts to them differently, so they need to
    /// survive as distinct variants instead of collapsing into `Auth`.
    #[test]
    fn the_two_stateful_codes_keep_their_own_variant() {
        assert!(matches!(ll_status_error("423"), Error::UserDisabled));
        assert!(ll_status_error("423").is_terminal());
        assert!(matches!(ll_status_error("901"), Error::TooManyConnections));
        assert!(ll_status_error("901").needs_long_backoff());
        assert!(matches!(ll_status_error("401"), Error::Auth(_)));
    }

    #[test]
    fn only_auth_codes_invalidate_the_token() {
        assert!(ll_status_invalidates_token("401"));
        assert!(ll_status_invalidates_token("403"));
        // 901 is the connection limit, not a verdict on the token. Discarding
        // it here would ask for a replacement over a connection the Miniserver
        // just refused. 500 and 503 report the Miniserver's own state, 423 the
        // user's — none of the four is about the credential.
        assert!(!ll_status_invalidates_token("901"));
        assert!(!ll_status_invalidates_token("500"));
        assert!(!ll_status_invalidates_token("503"));
        assert!(!ll_status_invalidates_token("423"));
        // Throttled: asking for another token would only add to it.
        assert!(!ll_status_invalidates_token("429"));
        assert!(!ll_status_invalidates_token("200"));
    }

    /// A Miniserver coming back up answers `checktoken` with 400, not 401. That
    /// used to leave the token in place, so every reconnect presented it again
    /// and the client never fell back to username and password.
    #[test]
    fn an_unnamed_refusal_still_costs_the_token() {
        for code in ["400", "404", "420", "412", ""] {
            assert!(
                ll_status_invalidates_token(code),
                "{code:?} must fall back to a fresh authentication"
            );
        }
    }

    #[test]
    fn payload_status_extraction() {
        assert_eq!(
            payload_ll_status(br#"{"LL":{"control":"x","Code":"401"}}"#).as_deref(),
            Some("401")
        );
        assert_eq!(payload_ll_status(b"not json"), None);
        assert_eq!(payload_ll_status(br#"{"other":1}"#), None);
    }
}
