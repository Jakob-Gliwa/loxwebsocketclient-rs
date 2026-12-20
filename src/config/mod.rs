//! Unpacking the Miniserver's configuration.
//!
//! The configuration XML lives in `/prog` on the Miniserver as a file named
//! `sps_<version>_<timestamp>.zip` or `.LoxCC`. [`select_newest_config`] picks
//! the current one from the directory listing, and [`unpack_config`] turns what
//! `/dev/fsget` returns for it - a bare LoxCC container or a zip holding
//! `sps0.LoxCC` - into the XML bytes. Neither touches the network.

mod listing;
mod loxcc;

use crate::error::Result;

/// The configuration XML, out of whichever wrapper it arrived in.
///
/// `payload` is either a bare LoxCC container (LZ4 behind a 16-byte header,
/// written by the Miniserver since firmware 17) or a zip archive holding it as
/// `sps0.LoxCC`; the two are told apart by their magic bytes. Every header field
/// is verified, and the output is capped at 64 MiB.
///
/// # Errors
///
/// [`Error::Protocol`](crate::Error::Protocol) if the payload is neither
/// layout, is truncated or corrupt, or would decompress past the size limit.
pub fn unpack_config(payload: &[u8]) -> Result<Vec<u8>> {
    loxcc::decompress(payload)
}

/// The newest configuration file named in a `/dev/fslist/prog/` listing.
///
/// Picks the highest `sps_<version>_<timestamp>` among the `.zip` and `.LoxCC`
/// entries, compared numerically, timestamp first: restoring an older project
/// deploys a lower version with a newer timestamp, and that is the active one.
/// On an equal timestamp the higher version wins; on an exact tie `.zip` wins.
/// Returns the bare file name.
///
/// # Errors
///
/// [`Error::Protocol`](crate::Error::Protocol) if the listing holds no such
/// file.
pub fn select_newest_config(listing: &[u8]) -> Result<String> {
    listing::select_newest_config(listing)
}
