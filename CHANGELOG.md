# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the crate follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the major version is `0`, the minor version is where breaking changes go.

Entries for 0.1.0 and 0.2.0 were reconstructed from the tagged history when this
file was introduced.

## [Unreleased]

## [0.7.1] - 2026-12-25

### Changed

- The `config` feature uses `lz4_flex` 1.0, which unpacks the configuration in
  safe Rust only.
- Updated the locked dependencies, among them `tokio` 1.55.0 and `thiserror`
  2.0.24. No change to the API of this crate.

## [0.7.0] - 2026-12-23

### Added

- `ConnectConfig::admin_access`, off by default, asks for a token with the
  right to Loxone Config. `config_xml` needs it since firmware 17.3.12.11 at
  the latest, which answers 403 to any other token; 17.3.11.12 still took it.
  A user without that right then fails the login with the new
  `Error::AdminAccessDenied` instead of a request later on; the error is
  terminal. A stored token is not reused across a change of the option.
  **Breaking** for a `ConnectConfig` built without `..ConnectConfig::new()`.

### Changed

- `build_acquire_token_cmd` and `cmd_request_token` take any `Into<u32>` as
  the permission, so that further rights can be asked for. A
  `TokenPermission` still works.
- `Error::CredentialsRejected` with 403 says that the user is locked or may
  not have the rights asked for.
- A 401 or 403 from `get_with_token`, and with it `config_xml`, names the
  token's rights and the firmware version: whether an endpoint accepts a token
  depends on both, and the bare status said neither. The firmware is asked for
  only then, with one unauthenticated request.
- `Error::HttpStatus` quotes what the Miniserver sent along with a refusal,
  shortened to one line without markup, hashes and serial numbers.
- Every session logs one `info` line with the token's rights and lifetime, and
  the firmware version if the preflight asked for it. `debug` adds the acquired
  token's rights and which configuration file was chosen and unpacked.

### Fixed

- An LL refusal of `getkey`, `getPublicKey` and `getcertificate` over HTTP is
  reported with its status instead of as a missing value. Firmware 17.3
  throttles `getkey` with 429, which now also has its own explanation.
- An error unpacking the configuration names the file.
- `authwithtoken` answering 429 keeps the token. It was thrown away and a new
  one asked for at once, from a Miniserver that had just asked for fewer
  requests.
- The `info` line about a learned serial number no longer contains it, since
  such lines get pasted into bug reports. It moved to `debug`.

## [0.6.1] - 2026-12-20

### Security

- Every spelling of a token command now goes as `jdev/sys/fenc/` through
  `send_command`: the `dev/` form, whose XML answer carries the token too, a
  leading slash, any letter case, and the deprecated `gettoken`. Before, only
  the exact `jdev/sys/getjwt/` and `jdev/sys/refreshjwt/` were, so over plain
  `ws://` (`allow_plaintext`) an application sending another spelling got the
  token back readable on the wire. A plaintext XML LL envelope in answer to a
  fully encrypted command is passed through like a JSON one.
- `FileTokenStore` creates its temporary file exclusively. It reopened a file
  at the predictable `*.tmp` name without `O_EXCL`, so a local user who could
  write to the token's directory could plant a symlink there and have the
  token written into a file of their choosing.
- `fetch_file` refuses command paths in any letter case, as it already did
  for `jdev/` and `dev/`: it sends its path in plaintext, so a token command
  in another spelling would have gone out readable over `ws://`.
- `ExpiredCertificates::KnownKeyOrFirstContact` settles the serial before it
  learns a key, so a connection racing it with another serial cannot leave its
  key behind as the known one. Its documentation now says that without a
  configured serial it accepts an expired certificate of any Miniserver once.

### Fixed

- An answer that arrives after its command timed out no longer goes to the
  next caller. Answers are matched to waiters by order, so such an answer
  shifted every answer after it for the rest of the session: a status query
  could return another output's state, and someone on the network path could
  bring that about by stalling the stream, even over TLS. A timed-out command
  now stays as a placeholder until the echo in a later answer shows whether
  that answer is its own (dropped) or the next command's (the placeholder is
  given up). Only an answer that could be either ends the session. A command
  that is never answered costs its timeout and nothing more.
- The documentation of `get_with_token` claimed nothing read off plain `http`
  could be used again. The one-time hash is not bound to the path: someone on
  the network path can hold the request back and spend the hash on a request
  of their own.

## [0.6.0] - 2026-12-20

### Added

- `ExpiredCertificates`, for Miniservers without internet access, which cannot
  renew their certificate. `LoxoneCloud` can accept an expired certificate
  with the right chain and serial, but only with the key of the last
  certificate that passed in full (`KnownKey`), or, when no key is known yet,
  once with any (`KnownKeyOrFirstContact`). The default, `Reject`, is the
  previous behaviour. A certificate that is not valid yet is always refused,
  and every acceptance of an expired one logs a warning.
- `LoxClient::miniserver_spki()` and `TlsContext::known_spki()` report the
  key of the last certificate that passed `LoxoneCloud` in full, so it can be
  stored and configured with `LoxoneCloudOptions::with_known_spki`.

### Changed

- **Breaking:** `TlsMode::LoxoneCloud { serial }` is now
  `TlsMode::LoxoneCloud(LoxoneCloudOptions)`. `LoxoneCloudOptions` is
  `#[non_exhaustive]` and built from `Default` with `with_serial`,
  `with_known_spki` and `with_expired`, so later options will not break
  callers again. Replace `TlsMode::LoxoneCloud { serial: Some(s) }` with
  `TlsMode::LoxoneCloud(LoxoneCloudOptions::default().with_serial(s))`.

## [0.5.0] - 2026-12-20

### Security

- The token no longer crosses plain `ws://` readable. `getjwt` and
  `refreshjwt` went out as `jdev/sys/enc/`, which encrypts only the command:
  the Miniserver's answer, token included, came back in the clear, and anyone
  listening on the LAN could log in with it for the token's lifetime (weeks for
  an App token). Both now go as `jdev/sys/fenc/`, which has the Miniserver
  encrypt the answer with the session key too, whether the client sends them
  itself or an application does through `send_command`.
- Fragmented WebSocket messages are capped at 64 MiB in total. The collector
  checked its limit per frame only, so a peer could append continuation frames
  until the process ran out of memory and aborted, before any authentication.
- `LoxHasher`, behind `UuidMap`, `UuidStrMap` and the `collect_*` helpers, is
  now foldhash under a per-process random seed. The unkeyed multiply-rotate
  hash could be inverted, so a payload could carry UUIDs that all collided and
  turn every insert into a scan of the map. Measured on UUID keys it is as fast
  as before. `LoxHasher` is no longer `Copy`.

### Added

- `TlsMode::LoxoneCloud { serial }` verifies a Miniserver reached by IP
  without trusting anything on first use. Its certificate is a public one for
  `*.{serial}.dyndns.loxonecloud.com`, so the chain is checked against the
  Mozilla roots as usual and the name against the serial instead of the address
  dialled. That keeps working across the certificate's renewals every few
  months, which a key pin may not. With `serial: None` the serial is learned
  from the first certificate that chains to a public root and carries a Loxone
  Cloud name; `LoxClient::miniserver_serial()` reports it so it can be stored
  and configured.
- `ConnectConfig::allow_plaintext` and `Error::PlaintextNotAllowed`.
- `HttpClient::tls()`.

### Changed

- **Breaking:** TLS by default. A bare host now means `https://` rather than
  `http://`, and a `http://` URL is refused with `Error::PlaintextNotAllowed`
  unless `allow_plaintext` is set, which is meant for Generation 1 Miniservers
  without TLS. Set it, or switch to `https://`, when upgrading.
- **Breaking:** the default `TlsMode` is `LoxoneCloud { serial: None }` instead
  of `WebPki`, and `TlsMode` is `#[non_exhaustive]`.
- **Breaking:** `LoxHasher` is no longer `Copy` (see Security).

## [0.4.1] - 2026-12-20

### Fixed

- `select_newest_config`, and with it `LoxClient::config_xml`, picks the
  configuration by timestamp first and version second. Sorting by version
  first chose the wrong file after restoring an older project, which deploys a
  lower version with a newer timestamp: `sps_9999_…` from before the restore
  won over the `sps_0272_…` just deployed.

## [0.4.0] - 2026-12-20

### Security

- The connect handshake no longer sends the user's password. `jdev/sys/getPublicKey`
  and `jdev/sys/getcertificate` need no credentials, yet both went out with
  HTTP Basic Auth on every connect and reconnect. Over `http://` that exposed
  the password to anyone on the LAN before the encrypted token login started,
  and in `PinOnFirstUse` it reached the server before the pin was established.
  `HttpClient::get_public_key`, `get_certificate` and `bootstrap_pin` lose
  their `username`/`password` parameters.
- `rsa` 0.10 replaces 0.9 and fixes RUSTSEC-2023-0071 (Marvin Attack). The
  advisory covered private-key operations, which this crate never performs, so
  it was accepted until now; the ignore in `.cargo/audit.toml` is gone.

### Fixed

- A rejected password no longer becomes a retry loop. Once a session had run,
  `getjwt` refusing the password was retried every `connect_delay_secs`, each
  attempt a failed login that brings the user closer to a lockout. It is now
  `Error::CredentialsRejected` (401, or 403 for a locked user) and waits
  `long_backoff_secs`; on the first connect it still fails `connect()`.
- Web tokens were refreshed every 15 seconds. The refresh was due a day before
  expiry, but a Web token lives 12 hours, so it was due at once and the 15 s
  floor took over for the whole session. The lead is now a day or half the
  remaining lifetime, whichever is shorter.
- A close frame during the handshake lost its close code: 4003 (login block),
  4007 (update) and 4008 (no event slots) were retried at the normal delay,
  and 4006 (user disabled) did not stop the client. It is now
  `Error::ClosedByMiniserver { code }` (4006 becomes `Error::UserDisabled`),
  with the same backoff and token handling as a close on a running session.
- A token close to expiry is no longer killed during the handshake before its
  replacement is acquired: the Miniserver closes the WebSocket on a
  `killtoken`, which ended the handshake. The old token is left to expire.
- `client_info` is URL-encoded in `getjwt`, as the protocol document asks; a
  space or slash in it broke the command.
- Control values are URL-encoded where they could not travel literally
  (space, `"`, `#`, `?`, control characters, non-ASCII), in `send_control`,
  `try_send_control` and `send_visu_control`. `/`, `(`, `)`, `,` and `%` stay
  as they are, so command arguments and values the caller already encoded
  work unchanged.
- `stop()` no longer stalls for three seconds on `killtoken`. A Gen2
  Miniserver answers a kill of the session's own token by closing the socket
  instead of replying; the client waited for the reply, then logged the kill
  as failed although it had taken effect. It now treats the close as success.
- Estimated message headers were not recognised. The Miniserver flags them
  with info byte `0x80`, the client checked `0x01`, so it took the exact
  header that follows for the payload and lost the message; seen with
  `data/LoxAPP3.json` over the WebSocket.

### Added

- `LoxClient::token_info` reports the token's expiry, its `tokenRights` and
  the Miniserver's `unsecurePass` verdict, without the token. `LxToken` gains
  `rights` and `unsecure_pass`; a weak password is logged as a warning.
- A required password change (firmware 17.3: 401 with reason
  `pwdChangeRequired`) is `Error::PasswordChangeRequired` and stops the client
  instead of retrying; the token is kept, as it stays valid until then.
  Multi-Factor Authentication (firmware 17.2: 460–467) is
  `Error::MfaRequired { code }` and stops the client too. Neither flow is
  completed by the client.
- `auth::derive_client_uuid` and `ConnectConfig::effective_client_uuid`.
- `LoxClient::structure_file` downloads `data/LoxAPP3.json` over the
  authenticated WebSocket, `LoxClient::structure_version` reads its version
  stamp, and `LoxClient::fetch_file` fetches any other file the same way.
- `LoxClient::config_xml` (feature `config`) lists `dev/fslist/prog/`, picks
  the newest deployment, downloads it and unpacks the LoxCC container (bare or
  zipped) into the configuration XML. The unpacking comes from loxMqttRelay,
  with its tests; the `config` module exposes it on its own too.
- `LoxClient::get_with_token` authenticates an HTTP request with a one-time
  hash of the session token (`?autht=…&user=…`) instead of the password. The
  Miniserver accepts each hash once, so nothing on the wire can be replayed,
  even over plain `http`. LL refusals served with HTTP 200 become
  `Error::HttpStatus`.
- `HttpClient::get` fetches any file from the Miniserver (e.g.
  `data/LoxAPP3.json`) over the session's TLS settings, so applications need
  no HTTP client of their own. Bodies are capped at `max_bytes`, non-`2xx` is
  an error, and redirects are not followed.
- `LoxClient::http` hands out the connection's `HttpClient`, sharing its
  `TlsContext` and certificate pin.
- `HttpClient::get_key` fetches a one-time `jdev/sys/getkey` key, and the
  constants `STRUCTURE_FILE` and `CMD_STRUCTURE_VERSION` name the structure
  file and its version command.
- Every answer the client fetches itself is now capped at `MAX_LL_BYTES`
  (1 MiB); before, a response was read into memory whatever its size.

### Changed

- `ConnectConfig::client_uuid` is now `Option<String>`, `None` by default, which
  derives a stable UUID from the URL, the user name and `client_info`. Every
  installation used to send the same hard-coded UUID, against the protocol
  document's request for one per client. `DEFAULT_CLIENT_UUID` is gone, and
  `DEFAULT_CLIENT_INFO` is now `"loxwebsocket"` instead of `"loxinflux"`. A
  token saved by a `TokenStore` under the old UUID is not reused; the first
  start after the upgrade acquires a new one.
- `Error` is `#[non_exhaustive]` and gains `ClosedByMiniserver`,
  `CredentialsRejected`, `PasswordChangeRequired` and `MfaRequired`.
- The README follows the protocol document for Loxone Config 17.3.
- MSRV raised from 1.99 to 1.100, the current stable release.
- `crypto::rsa_key::import_public_key` returns `rsa::PublicKey` from `rsa`
  0.10, formerly `RsaPublicKey` from 0.9. Code that names the type needs `rsa`
  0.10 too.
- The `tokio` dependency no longer enables `rt-multi-thread` and `signal`; the
  library only needs `rt`. Applications that used `#[tokio::main]` or
  `tokio::signal` through this crate's features must enable them on their own
  `tokio` dependency.
- Randomness for the AES session key, IV and salt and for the RSA padding now
  comes straight from the operating system via `getrandom` 0.4. The direct
  `rand` dependency is gone (it stays in the tree only through
  `fastwebsockets`).
- Semver-compatible dependency updates, among them `hyper` 1.13, `rustls`
  0.23.49 and `tokio` 1.54.2. `rustls` 0.23.48 deprecated its *ring* provider
  for lacking post-quantum key exchange; the Miniserver does not offer
  X25519MLKEM768, so *ring* stays.

## [0.3.2] - 2026-10-30

### Security

- `rustls` 0.23.46 fixes RUSTSEC-2026-0346 (`Debug` impls for client session
  values exposed TLS secrets), RUSTSEC-2026-0347 (buffered application data sent
  to the outer server after ECH rejection), RUSTSEC-2026-0348 (Brotli
  certificate decompression could allocate up to 1 GiB before authentication)
  and RUSTSEC-2026-0349 (unauthenticated `ServerHello` could downgrade later
  connections to classical key exchange).
- `rustls-webpki` 0.103.16 fixes RUSTSEC-2026-0382 (certificate verification
  could accept distrusted intermediates) and `webpki-roots` 1.0.11 fixes
  RUSTSEC-2026-0381 (bundled roots trusted distrusted emSign intermediates).
- `ctutils` 0.4.7, pulled in through `digest`, fixes RUSTSEC-2026-0385
  (non-constant-time mask generation). The crate only hashes and computes HMACs
  and never compares MACs, so this was not reachable from its own code.
- `tokio` 1.54.1 replaces a release flagged as unsound for `AsyncFd`
  (RUSTSEC-2026-0386); this crate does not use `AsyncFd`.

### Changed

- **MSRV raised from 1.86 to 1.99.** The `ctutils` fix needs Rust 1.87, and the
  dependency graph is now resolved against the current toolchain instead of the
  oldest one that happens to work. The CI job follows.
- Remaining dependencies refreshed (`uuid` 1.29, `aes` 0.9.3, `sha2` 0.11.1,
  `icu_*` 2.4). `rand` stays on 0.8 on purpose: `rsa` 0.9 and `fastwebsockets`
  are built against `rand_core` 0.6, so 0.10 would only add a second copy.
- Internal changes for the Clippy lints of Rust 1.99: collapsed `if` chains,
  `is_multiple_of`, `Atomic::try_update` instead of the deprecated
  `fetch_update`, and `as_chunks::<8>()` in the eight-byte scanners of
  `pending` and `collect`. No behavioural change.

## [0.3.1] - 2026-10-06

### Security

- `rustls` is updated to 0.23.45, which fixes
  [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285): TLS 1.3
  handshake messages were accepted at the wrong encryption level when they
  followed a key-changing message in the same record. The handshake transcript
  stays authenticated, so this does not let a network attacker alter or complete
  a handshake (CVSS 5.3). The crate's own requirement (`rustls = "0.23"`) already
  allowed the fixed version; consumers with an older `Cargo.lock` need
  `cargo update -p rustls`.

### Changed

- Refreshed the remaining dependencies to their latest versions compatible with
  Rust 1.86, among them `rustls-webpki` 0.103.15, `tokio-rustls` 0.26.6,
  `hyper` 1.11.1, `tokio` 1.53.2 and `sonic-rs` 0.5.10. No API changes.

## [0.3.0] - 2026-08-22

### Fixed

- **Every reconnect that had a token was wedged.** The handshake pre-flighted the
  stored token with `jdev/sys/checktoken` before authenticating with it. The
  protocol document does not list that command in the authentication flow —
  "Authenticating using tokens" is `getkey` followed by `authwithtoken`, and
  `checktoken` is documented separately as a way to verify a token *without*
  renewing it. Firmware refuses it with `400 Bad request` on a connection that
  has not authenticated yet, whatever the token is worth. So the handshake asked
  a question the Miniserver will not answer, took the refusal for a verdict on
  the token, and failed the session with the token still in memory — and the next
  reconnect did exactly the same thing, indefinitely. The first connect of a
  process was unaffected, because with no token it goes straight to `getjwt`,
  which is why restarting the process looked like a fix. The pre-flight is gone;
  reuse is now `getkey` + `authwithtoken`, as documented. `LoxClient::check_token`
  still uses `checktoken` for its documented purpose, on a live session.

- A refusal of `authwithtoken` now costs the token whatever status code carries
  it. Only `401` and `403` used to count, so any other refusal failed the session
  without discarding the token, and the next reconnect presented it again. See
  the `ll_status_invalidates_token` note below.

- A token refresh the Miniserver refuses no longer retries forever. Refreshes
  only run inside the last day of a token's life, and a failure was logged and
  rescheduled — for a token that close to expiry, every 15 seconds, indefinitely,
  on a credential that was about to expire anyway. After three consecutive
  failures the session is now dropped deliberately; the reconnect re-runs the
  handshake, which is the only place that can tell a dead token from a live one
  and fall back to a fresh authentication.

### Changed

- **Behavioural break.** `auth::flow::ll_status_invalidates_token` now answers
  `true` for every LL status except `200`, `423`, `500`, `503` and `901`; it
  previously answered `true` only for `401` and `403`. The signature is
  unchanged, so nothing fails to compile — code that depends on the old set has
  to be looked at rather than being caught by the compiler. The set is now
  defined by its complement: the token survives only a refusal that describes the
  Miniserver's own state or the user's account. Everything else, including status
  codes this crate has no name for, costs the token, because the two mistakes are
  not symmetric — treating a live token as dead costs one round trip, treating a
  dead one as live costs the connection until the process restarts.

- Handshake failures name the step that produced them. `keyexchange`, `getkey`
  and `authwithtoken` now carry a step prefix the way `getkey2` and `getjwt`
  already did, so `authentication failed: LL status 400` no longer leaves four
  candidate commands to pick between — which is what made the bug above take as
  long to find as it did. A refused token is logged with both the step and the
  status code that refused it.

## [0.2.0] - 2026-08-07

### Changed

- The command encryption path was fused into a single pass: one allocation per
  outgoing command instead of five plus an AES key schedule.

### Fixed

- Fire-and-forget controls are refused with `Error::NotConnected` instead of
  being queued on a session that does not exist, where they would have parked the
  caller for the whole reconnect delay and then sent a stale value.

## [0.1.0] - 2026-08-07

Initial release.

[Unreleased]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.7.1...HEAD
[0.7.1]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/releases/tag/v0.1.0
