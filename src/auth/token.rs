//! Loxone token (`validUntil` is seconds since 2009-01-01 UTC).

use crate::crypto::HashAlg;
use std::time::{SystemTime, UNIX_EPOCH};

/// Unix timestamp of 2009-01-01 00:00:00 UTC.
pub const LOXONE_EPOCH: i64 = 1_230_768_000;

/// JWT token state, held in memory only.
///
/// The token is bearer material equivalent to the user's password, so the
/// `Debug` implementation prints its length and expiry but never its value.
#[derive(Clone, Default)]
pub struct LxToken {
    pub token: String,
    pub valid_until: i64,
    pub hash_alg: HashAlg,
    /// `tokenRights`: one bit per permission granted with the token.
    pub rights: Option<u32>,
    /// `unsecurePass`: the Miniserver considers the user's password weak.
    pub unsecure_pass: Option<bool>,
}

impl std::fmt::Debug for LxToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LxToken")
            .field("token", &Redacted(self.token.len()))
            .field("valid_until", &self.valid_until)
            .field("hash_alg", &self.hash_alg)
            .field("rights", &self.rights)
            .field("unsecure_pass", &self.unsecure_pass)
            .finish()
    }
}

/// What the Miniserver said about the session's token, without the token.
///
/// Returned by [`LoxClient::token_info`](crate::LoxClient::token_info).
/// `rights` and `unsecure_pass` are `None` until an answer has carried them;
/// a token restored from a [`TokenStore`](crate::TokenStore) gets them with
/// the first `authwithtoken`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TokenInfo {
    /// End of the token's life, in seconds since 2009-01-01 UTC as the
    /// Miniserver sends it.
    pub valid_until: i64,
    /// The same moment as wall-clock time.
    pub expires_at: SystemTime,
    /// `tokenRights`: one bit per permission granted with the token.
    pub rights: Option<u32>,
    /// `unsecurePass`: the Miniserver considers the user's password weak. The
    /// protocol document asks clients to warn prominently and have it changed.
    pub unsecure_pass: Option<bool>,
}

impl TokenInfo {
    pub(crate) fn of(token: &LxToken) -> Option<Self> {
        if token.is_empty() {
            return None;
        }
        let unix = (LOXONE_EPOCH + token.valid_until).max(0) as u64;
        Some(Self {
            valid_until: token.valid_until,
            expires_at: UNIX_EPOCH + std::time::Duration::from_secs(unix),
            rights: token.rights,
            unsecure_pass: token.unsecure_pass,
        })
    }
}

/// `tokenRights` for a log line: the granted permissions by name, then the
/// bitmap itself, e.g. `App|OpModes|AD|AdoptUI (0x684)`.
///
/// Names follow the "List of permission bit-flags" of the protocol document. A
/// bit it does not list only shows in the bitmap.
pub(crate) struct Rights(pub Option<u32>);

const RIGHTS: [&str; 17] = [
    "Admin",
    "Web",
    "App",
    "Config",
    "FTP",
    "EditUser",
    "Expert",
    "OpModes",
    "SysWS",
    "AD",
    "AdoptUI",
    "UserMgmt",
    "DeviceMgmt",
    "PluginMgmt",
    "TrustJWT",
    "TriggerUpdate",
    "TriggerBackup",
];

impl std::fmt::Display for Rights {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Some(bits) = self.0 else {
            return f.write_str("not reported");
        };
        let mut separator = "";
        for (bit, name) in RIGHTS.iter().enumerate() {
            if bits & (1 << bit) != 0 {
                write!(f, "{separator}{name}")?;
                separator = "|";
            }
        }
        if separator.is_empty() {
            f.write_str("none")?;
        }
        write!(f, " ({bits:#x})")
    }
}

/// Renders as `<redacted, N bytes>` — or `<empty>` for zero length.
pub(crate) struct Redacted(pub usize);

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0 == 0 {
            f.write_str("<empty>")
        } else {
            write!(f, "<redacted, {} bytes>", self.0)
        }
    }
}

impl LxToken {
    pub fn new(token: impl Into<String>, valid_until: i64, hash_alg: HashAlg) -> Self {
        Self {
            token: token.into(),
            valid_until,
            hash_alg,
            rights: None,
            unsecure_pass: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.token.is_empty()
    }

    /// Seconds until expiry (may be negative).
    pub fn seconds_to_expire(&self) -> i64 {
        let expiry = LOXONE_EPOCH + self.valid_until;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        expiry - now
    }

    pub fn clear(&mut self) {
        self.token.clear();
        self.valid_until = 0;
        self.rights = None;
        self.unsecure_pass = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_info_carries_no_token() {
        assert!(TokenInfo::of(&LxToken::default()).is_none());
        let mut t = LxToken::new("secret", 0, HashAlg::Sha256);
        t.rights = Some(4);
        let info = TokenInfo::of(&t).unwrap();
        assert_eq!(
            info.expires_at,
            UNIX_EPOCH + std::time::Duration::from_secs(LOXONE_EPOCH as u64)
        );
        assert_eq!(info.rights, Some(4));
        assert!(!format!("{info:?}").contains("secret"));
    }

    #[test]
    fn rights_are_named_and_keep_the_bitmap() {
        // What firmware 17.3 grants for the App permission.
        assert_eq!(
            Rights(Some(0x684)).to_string(),
            "App|OpModes|AD|AdoptUI (0x684)"
        );
        assert_eq!(Rights(Some(1)).to_string(), "Admin (0x1)");
        // A bit the document does not list still shows.
        assert_eq!(Rights(Some(0x20004)).to_string(), "App (0x20004)");
        assert_eq!(Rights(Some(0)).to_string(), "none (0x0)");
        assert_eq!(Rights(None).to_string(), "not reported");
    }

    #[test]
    fn epoch_constant() {
        // 2009-01-01 UTC
        assert_eq!(LOXONE_EPOCH, 1_230_768_000);
    }

    #[test]
    fn far_future_positive() {
        let t = LxToken::new("x", 50 * 365 * 24 * 3600, HashAlg::Sha1);
        assert!(t.seconds_to_expire() > 0);
    }

    #[test]
    fn debug_redacts_the_token() {
        let raw = "eyJhbGciOiJIUzI1NiJ9.secret";
        let t = LxToken::new(raw, 1, HashAlg::Sha256);
        let rendered = format!("{t:?}");
        assert!(!rendered.contains("secret"));
        assert!(!rendered.contains("eyJ"));
        assert!(rendered.contains(&format!("<redacted, {} bytes>", raw.len())));
        assert!(format!("{:?}", LxToken::default()).contains("<empty>"));
    }
}
