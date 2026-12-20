//! Picking the configuration file out of a `/dev/fslist/prog/` listing.

use crate::error::{Error, Result};

/// The most recent configuration file in a `/prog` directory listing.
///
/// There is no fixed-name pointer to the active configuration (confirmed with
/// Loxone), so the newest is picked by `(timestamp, version)`. The timestamp
/// comes first because it records when the file was saved or deployed, while
/// the project version does not reliably rise: restoring an older project
/// deploys a lower version with a newer timestamp. Matched over the
/// raw bytes because the listing declares no charset and the pattern is pure
/// ASCII: not decoding at all removes the question entirely.
pub(crate) fn select_newest_config(listing: &[u8]) -> Result<String> {
    let best = candidates(listing)
        .map(|(whole, version, timestamp)| {
            // The filename is a real third key: on an exact tie ".zip" beats
            // ".LoxCC", which is what a fresh upload produces.
            (numeric_key(timestamp), numeric_key(version), whole)
        })
        .max();

    match best {
        Some((_, _, name)) => Ok(String::from_utf8_lossy(name).into_owned()),
        None => Err(Error::protocol("No configuration files found")),
    }
}

/// Every non-overlapping match of `sps_([0-9]+)_([0-9]+)\.(?:zip|LoxCC)`, left
/// to right, as `(whole name, version digits, timestamp digits)`.
///
/// Written out by hand rather than with the `regex` crate, which would be a
/// dependency for one fixed pattern. `[0-9]` and not a Unicode digit class, so
/// the question of what counts as a digit never arises. `Emergency.LoxCC` and
/// the other files in /prog do not match.
fn candidates(listing: &[u8]) -> impl Iterator<Item = (&[u8], &[u8], &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        while at < listing.len() {
            match match_at(&listing[at..]) {
                Some((len, version, timestamp)) => {
                    let whole = &listing[at..at + len];
                    at += len;
                    return Some((whole, version, timestamp));
                }
                None => at += 1,
            }
        }
        None
    })
}

/// The pattern anchored at the start of `text`: its length and the two digit runs.
fn match_at(text: &[u8]) -> Option<(usize, &[u8], &[u8])> {
    let rest = text.strip_prefix(b"sps_")?;
    let (version, rest) = take_digits(rest)?;
    let rest = rest.strip_prefix(b"_")?;
    let (timestamp, rest) = take_digits(rest)?;
    let rest = rest.strip_prefix(b".")?;
    let extension = if rest.starts_with(b"zip") {
        3
    } else if rest.starts_with(b"LoxCC") {
        5
    } else {
        return None;
    };
    Some((text.len() - rest.len() + extension, version, timestamp))
}

/// A non-empty run of ASCII digits at the start of `text`, and what follows it.
fn take_digits(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = text.iter().take_while(|b| b.is_ascii_digit()).count();
    (len > 0).then(|| text.split_at(len))
}

/// A decimal string ordered as a number, without parsing it.
///
/// Parsing would put a ceiling on how many digits a field may have, and a
/// firmware that one day writes more would silently reorder the candidates. For
/// non-negative decimals, comparing `(length, digits)` after stripping leading
/// zeros *is* numeric order, and it cannot overflow.
fn numeric_key(digits: &[u8]) -> (usize, &[u8]) {
    let stripped = match digits.iter().position(|&b| b != b'0') {
        Some(at) => &digits[at..],
        // All zeros: keep one, so "0000" and "0" compare equal.
        None => &digits[digits.len().saturating_sub(1)..],
    };
    (stripped.len(), stripped)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FW17_LISTING: &str = "\
Emergency.LoxCC
sps_0252_20260430003125.zip
sps_0272_20260727223721.LoxCC
Music.json
";

    #[test]
    fn the_newest_configuration_wins() {
        assert_eq!(
            select_newest_config(FW17_LISTING.as_bytes()).unwrap(),
            "sps_0272_20260727223721.LoxCC"
        );
    }

    /// After restoring an older project the higher version is the older
    /// deployment (the case loxInFlux's loader regression test guards).
    #[test]
    fn the_timestamp_decides_over_the_version() {
        let listing = b"sps_9999_20260727223718.zip\nsps_0272_20260727223721.LoxCC\n";
        assert_eq!(
            select_newest_config(listing).unwrap(),
            "sps_0272_20260727223721.LoxCC"
        );
    }

    #[test]
    fn numbers_compare_numerically_and_not_as_text() {
        let listing = b"sps_1_9.zip\nsps_1_10.zip\n";
        assert_eq!(select_newest_config(listing).unwrap(), "sps_1_10.zip");
        // On an equal timestamp the version decides, numerically too.
        let listing = b"sps_9_20260101000000.zip\nsps_10_20260101000000.zip\n";
        assert_eq!(
            select_newest_config(listing).unwrap(),
            "sps_10_20260101000000.zip"
        );
    }

    #[test]
    fn leading_zeros_do_not_change_the_order() {
        let listing = b"sps_0253_20260430003125.zip\nsps_252_020260430003125.zip\n";
        // Same timestamp once the zero is stripped; 253 beats 252.
        assert_eq!(
            select_newest_config(listing).unwrap(),
            "sps_0253_20260430003125.zip"
        );
    }

    /// On an exact tie the filename decides, and ".zip" wins.
    ///
    /// The filename is a real third sort key, and '.zip' sorts after '.LoxCC'.
    /// A fresh upload puts both in /prog seconds apart, so this is reachable.
    #[test]
    fn a_dead_tie_is_broken_by_the_filename() {
        let listing = b"sps_1_2.LoxCC\nsps_1_2.zip\n";
        assert_eq!(select_newest_config(listing).unwrap(), "sps_1_2.zip");
    }

    #[test]
    fn an_absurdly_long_number_does_not_overflow() {
        let huge = "9".repeat(25);
        let listing = format!("sps_1_2.zip\nsps_1_{huge}.zip\nsps_{huge}_1.zip\n");
        assert_eq!(
            select_newest_config(listing.as_bytes()).unwrap(),
            format!("sps_1_{huge}.zip")
        );
    }

    #[test]
    fn a_listing_without_candidates_is_an_error() {
        for listing in [&b"Emergency.LoxCC\nMusic.json\n"[..], b""] {
            match select_newest_config(listing) {
                Err(Error::Protocol(message)) => {
                    assert_eq!(message, "No configuration files found");
                }
                other => panic!("expected a protocol error, got {other:?}"),
            }
        }
    }
}
