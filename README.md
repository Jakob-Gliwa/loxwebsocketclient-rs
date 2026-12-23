# loxwebsocket

[![CI](https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/Jakob-Gliwa/loxwebsocketclient-rs/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/loxwebsocket.svg)](https://crates.io/crates/loxwebsocket)
[![docs.rs](https://img.shields.io/docsrs/loxwebsocket)](https://docs.rs/loxwebsocket)

> **Pre-1.0.** `0.x` releases may change the public API in a breaking way on a minor version bump, per [SemVer](https://semver.org/#spec-item-4). `ConnectConfig` in particular has grown fields in the past few releases; expect more before `1.0`. Pin an exact version if that is a problem for you.

High-performance Rust WebSocket client for the [Loxone Miniserver](https://www.loxone.com/) (protocol document for Loxone Config 17.3).

Targets Miniserver firmware v15 and newer; the legacy `gettoken` / `refreshtoken` paths are gone. Edition 2024, MSRV 1.100 (verified in CI against the committed `Cargo.lock`).

## Design

| Concern | Choice |
|---|---|
| Transport | `tokio` + [`fastwebsockets`](https://github.com/denoland/fastwebsockets), read/write halves split before the Loxone handshake |
| Hot path | Sync [`LoxHandler`](https://docs.rs/loxwebsocket/latest/loxwebsocket/trait.LoxHandler.html) callbacks on the reader task (zero-copy borrows) |
| Events | Streamed **per record** — no `HashMap` batching |
| Encryption | AES-256-CBC **ZeroBytePadding**, RSA PKCS#1 v1.5 session wrap |
| Commands | Pipelined up to `max_pending_commands`, correlated FIFO against `LL.control` |
| TLS | `rustls` + `ring` only; one crypto provider, one HTTP stack |

## Quick start

```rust
use loxwebsocket::{ConnectConfig, LoxClient, LoxHandler, LoxoneUuid};

struct PrintHandler;

impl LoxHandler for PrintHandler {
    fn on_value(&mut self, uuid: &LoxoneUuid, value: f64) {
        println!("{uuid} = {value}");
    }
}

#[tokio::main]
async fn main() -> loxwebsocket::Result<()> {
    // TLS by default; the certificate is verified against the Miniserver's
    // serial number, so reaching it by IP needs no pinning (see TLS below).
    let cfg = ConnectConfig::new("192.168.1.5", "user", "pass");

    let client = LoxClient::connect(cfg, PrintHandler).await?;
    println!("state = {}", client.state()); // ConnState::Connected
    client.send_control("some-uuid", "on").await?;
    // …
    client.stop().await?;
    Ok(())
}
```

### Example binary

```bash
LOX_URL=https://192.168.1.5 LOX_USER=admin LOX_PASS=secret \
  cargo run --example listen --release
```

`LOX_TLS` accepts `cloud` (default; `LOX_SERIAL` sets the serial), `webpki`, `tofu` and `insecure`. A `http://` URL is accepted only for a Miniserver without TLS.

## TLS

The client speaks TLS by default: a bare host means `https://`, and a `http://` URL is refused with `Error::PlaintextNotAllowed` unless `ConnectConfig::allow_plaintext` is set. That is meant for Generation 1 Miniservers, which have no TLS; on them everything but the login can be read on the network path.

A Gen2 Miniserver presents a public Let's Encrypt certificate for `*.{serial}.dyndns.loxonecloud.com`, so it can be verified properly even when reached by IP. `TlsMode` selects the policy:

| Variant | Verifies | Use for |
|---|---|---|
| `LoxoneCloud(LoxoneCloudOptions)` (default) | Full chain against the Mozilla root store, name against the Miniserver's serial | Miniservers reached by IP or local name |
| `WebPki` | Full chain + the dialled hostname | Miniservers reached under a name their certificate carries |
| `PinOnFirstUse` | Leaf SPKI, learned on first contact, enforced afterwards | Certificates no public root vouches for |
| `Pinned { spki_sha256 }` | Leaf SPKI against an out-of-band fingerprint | As above, without a trust-on-first-use window |
| `Insecure` | Nothing | Explicit opt-out; logs a warning |

`LoxoneCloud` keeps working across certificate renewals, which happen every few months and may change the key a pin depends on. Without a serial it learns it from the first certificate that chains to a public root and carries a Loxone Cloud name; `LoxClient::miniserver_serial()` reports it, so an application can store it and configure it from then on with `LoxoneCloudOptions::with_serial`. The serial is the twelve hex digits on the device and in Loxone Config; colons and dashes are ignored.

### Miniservers without internet access

A Miniserver that cannot reach Loxone does not renew its certificate, and after at most 90 days `LoxoneCloud` refuses it as expired. `LoxoneCloudOptions::with_expired` decides what happens then:

| `ExpiredCertificates` | An expired certificate with the right chain and serial is accepted |
|---|---|
| `Reject` (default) | never |
| `KnownKey` | only with the key of the last certificate that passed in full |
| `KnownKeyOrFirstContact` | as `KnownKey`; with no key known yet, the first one, whose key is then learned |

The known key is recorded on every connection whose certificate passes in full, so a renewal with a new key replaces it. `LoxClient::miniserver_spki()` reports it; store it with the serial and pass it back with `LoxoneCloudOptions::with_known_spki`, or it has to be learned again after a restart. Every connection that accepts an expired certificate logs a warning, and a certificate that is not valid yet is refused under every policy.

With `KnownKey` the expiry date stops limiting one key: the one the Miniserver last proved with a valid certificate. `KnownKeyOrFirstContact` accepts, once, any key Loxone ever certified for the serial, including one from an older certificate, and without a configured serial any expired Loxone certificate at all; use it only with the serial set, and only for a Miniserver whose certificate had already expired before the application first connected.

A Miniserver that was never online has no Loxone certificate at all; use `Pinned` with a certificate of your own, or `Insecure`.

`PinOnFirstUse` is trust on first use: the pin comes from the first TLS handshake or from `jdev/sys/getcertificate`, both unauthenticated at that moment, and it lives in memory only.

### Credentials on the wire

The connect handshake never sends the password in the clear: `jdev/sys/getPublicKey` and `jdev/sys/getcertificate` go out without credentials, and the login itself runs as an RSA/AES-encrypted token exchange over the WebSocket, even on plain `ws://`.

`HttpClient::get` with `credentials` is the exception you opt into; `LoxClient::get_with_token` and `config_xml` need no password at all. Its `credentials` travel as HTTP Basic Auth, which over `http://` anyone on the network path can read. On a Gen2 Miniserver keep the default `https://`; Gen1 Miniservers have no TLS, so there Basic Auth is always readable on the LAN.

## Files from the Miniserver

`LoxClient` fetches what applications usually need without them knowing the Loxone paths, and without the password ever going over the network:

| Method | Returns | Transport |
|---|---|---|
| `structure_version()` | `lastModified` stamp of the structure file | encrypted command on the WebSocket |
| `structure_file()` | `data/LoxAPP3.json` | plaintext file request on the authenticated WebSocket |
| `config_xml()` *(feature `config`)* | the deployed project as XML, unpacked from its LoxCC container | HTTP `dev/fslist` + `dev/fsget` with a one-time token hash; set `admin_access` |
| `fetch_file(path)` | any other file, raw | as `structure_file()` |
| `get_with_token(path, …)` | any HTTP endpoint the WebSocket does not serve | HTTP with a one-time token hash |

```rust,ignore
if client.structure_version().await? != cached_version {
    let structure = client.structure_file().await?;
    let config = client.config_xml().await?; // features = ["config"]
}
```

Why the transports differ: the Miniserver serves files on the WebSocket only for a plaintext request (an encrypted one gets 404), and the filesystem API not at all there. Over HTTP the session's token stands in for the password: each request fetches a fresh key from `jdev/sys/getkey` and sends `?autht={hash}&user={user}`, which the Miniserver accepts exactly once. A hash read off the wire is worthless, so this holds on plain `http://` and on Gen1 Miniservers without TLS. An LL refusal the Miniserver serves with HTTP 200 (`{"LL":{"Code":"403"}}`, `<LL Code="403"/>`) is reported as `Error::HttpStatus` with that code. On a 401 or 403 the message also names the token's rights and the firmware version, since whether an endpoint accepts a token depends on both.

`LoxClient::http()` returns the underlying `HttpClient`, which shares the session's `TlsContext` and pin. Its `get` is a single-request client by design: every response is capped at `max_bytes`, any status other than `2xx` is an `Error::HttpStatus`, and redirects are not followed (a `3xx` error names its `Location`).

## Tokens

Tokens are held in memory and never exposed through a getter; `LoxClient::token_info()` reports what the Miniserver said about the token instead — expiry, granted rights (`tokenRights`) and whether it considers the password weak (`unsecurePass`, also logged as a warning). By default they are also **transient** — each process start acquires a new one; see [Persisting the token](#persisting-the-token) to change that.

| Event | Effect on the token |
|---|---|
| Transport disconnect, reconnect | Reused via `getkey` + `authwithtoken` |
| Close code 4004 / 4005 / 4006 (user changed or disabled) | Discarded |
| Any `authwithtoken` refusal except 423 / 500 / 503 / 901 | Discarded, new one acquired |
| 401 with reason `pwdChangeRequired` (firmware 17.3) | **Kept** — it stays valid until the password is changed; the client stops with `Error::PasswordChangeRequired` |
| `LL` 901 (connection limit reached) | **Kept**; the Miniserver is full, which says nothing about the token. Long backoff |
| Less than 5 minutes of lifetime left | Replaced with a new one; the old one is left to expire, because a `killtoken` makes the Miniserver close the connection the handshake runs on |
| `stop()` | `killtoken` (best effort, short timeout) before the close frame, unless `kill_token_on_stop` is off |
| `drop()` without `stop()` | Same graceful shutdown, but nothing waits for it to finish |

`ConnectConfig::token_permission` picks the lifespan class: `TokenPermission::Web` (ID 2; 12 hours on firmware 17) or `TokenPermission::App` (ID 4, weeks, the default). A running session refreshes its token a day before it expires, or halfway through its remaining life when that is shorter — a Web token after 6 hours. `LoxClient::check_token()` asks the Miniserver whether the current token is still valid without revealing it.

### Admin access

By default the token carries only what the App or Web permission brings, which covers controls, status updates and the structure file. An application that downloads the configuration (`config_xml()`) should ask for more:

```rust,ignore
let cfg = ConnectConfig {
    admin_access: true,
    ..ConnectConfig::new("192.168.1.5", "user", "password")
};
```

The one token of the session then also carries the right to Loxone Config, to which the Miniserver adds Admin and the system-level web services. Firmware 17.3.12.11 serves the configuration to no other token (17.3.11.12 still did). This takes a Miniserver user with admin rights; without the Config right `connect()` fails with `Error::AdminAccessDenied`, and a user who loses it later stops the client with the same error. Leave it off when you do not need it. If a request is refused for want of the right, its 403 error names the option.

### Client identity

The Miniserver lists a user's tokens by client UUID and description. `ConnectConfig::client_uuid` defaults to `None`, which derives a stable UUID from the URL, the user name and `client_info` (`ConnectConfig::effective_client_uuid()` shows it); set it to use one of your own. Give every application its own `client_info` (default `"loxwebsocket"`): it names the client in the Miniserver's token list, goes out URL-encoded, and keeps the derived UUIDs of two applications sharing a user apart.

### Persisting the token

Setting `ConnectConfig::token_store` mirrors the token into a `TokenStore`, and a later start authenticates with what it finds there instead of spending a `getkey2` + `getjwt` round trip on a new one. The crate ships `FileTokenStore`, which keeps one token in one file — written atomically, and on Unix created with mode `0600` in a `0700` directory. A keyring-backed store is a stronger choice; implement the trait for it.

```rust
use loxwebsocket::{ConnectConfig, FileTokenStore};
use std::sync::Arc;

let cfg = ConnectConfig {
    // A graceful stop kills the token by default, which would leave the store
    // holding something already dead.
    kill_token_on_stop: false,
    ..ConnectConfig::new("https://192.168.1.5", "user", "pass")
}
.with_token_store(Arc::new(FileTokenStore::new("/var/lib/myapp/lox_token.cfg")));
```

Two things worth knowing:

- A saved token is bound to the Miniserver URL, the user name and the client UUID it was issued for, and is ignored when any of those change. Spelling the same Miniserver two ways costs a fresh token rather than risking the wrong one.
- The saved file holds bearer material equivalent to the password. Nothing recovers from it leaking except the token expiring, so keep it on storage only the account running the client can read.

## Connection behaviour

| `ConnectConfig` field | Default | Meaning |
|---|---|---|
| `local_only` | `false` | Abort instead of reconnecting when the Miniserver reports the connection as remote (`Error::NotLocal`) |
| `read_idle_timeout_secs` | 150 | Reader idle window, widened automatically for the payload length a message header announces |
| `max_missed_keepalives` | 3 | Unanswered keepalives tolerated before the session is discarded |
| `max_pending_commands` | 32 | Ceiling on pipelined commands; further `send_command` calls fail fast |
| `command_channel_depth` | 32 | Depth of the queue between the façade and the writer task. The writer encrypts each command individually, so one inbound message that fans out into dozens of controls can fill it on a perfectly healthy connection |
| `long_backoff_secs` | 300 | Delay after close code 4003, 4007 or 4008 (also during the handshake), after `Error::NoEventSlots` or `Error::TooManyConnections`, and after `Error::CredentialsRejected` once a session has run |
| `keepalive_secs` | 60 | Plaintext `keepalive` period |
| `connect_delay_secs` | 15 | Delay between ordinary reconnect attempts |
| `command_timeout_secs` | 30 | Encrypted request/response deadline |
| `max_reconnect_attempts` | 0 | `0` is unlimited. Bounds *consecutive* failures: the budget is cleared by a session that lasted at least 60 s, so a long-lived client is never shut down for reconnecting often, while a Miniserver that accepts the handshake and drops it again still runs into the cap |

### Sending controls

Only a running session's writer task drains the command channel, so between two sessions there is nobody to drain it. Both control methods therefore refuse with `Error::NotConnected` unless the state is `Connected`, rather than queueing a value that would go out — or park its caller — up to `long_backoff_secs` later. `send_command` is deliberately exempt: the handshake and the token refresher use it before the state reaches `Connected`.

| Method | On a full queue | Use when |
|---|---|---|
| `send_control(uuid, value).await` | waits for room | the value matters more than the latency |
| `try_send_control(uuid, value)` | `Err(Error::Backpressure)`, immediately | the caller has a QoS-0 contract and would rather drop or coalesce the value than wait |

Values go out as `jdev/sps/io/{uuid}/{value}`. Characters that would change the command's shape are URL-encoded — space, `"`, `#`, `?`, control characters and anything outside ASCII — while `/`, `(`, `)`, `,` and `%` stay literal, so `manualPosition/50`, `hsv(10,20,30)` and values the caller already encoded keep working.

`try_send_control` is synchronous and never yields, so a burst can be offered to it in a loop and the refusals counted. Both refusal reasons show up in `LoxMetrics` as `controls_rejected_offline` and `controls_rejected_backpressure`; a steady stream of the latter on a live connection means `command_channel_depth` is too small for the fan-out.

Unless both `receive_updates` and `local_only` are off, each connect attempt is preflighted against `jdev/cfg/apiKey` and `jdev/cfg/api` (both are needed: `hasEventSlots` only appears on the latter, and some firmwares return `LL.value` as a single-quoted string). `hasEventSlots == false` becomes `Error::NoEventSlots` and earns the long backoff, `local == false` under `local_only` becomes `Error::NotLocal` and stops the client outright. An HTTP probe that simply fails is not treated as a verdict — the WebSocket attempt still runs.

Some conditions end the client rather than starting a retry loop, because only a person can lift them: `Error::NotLocal`; `Error::UserDisabled` from either `LL` 423 or close code 4006; `Error::PasswordChangeRequired` (401 with reason `pwdChangeRequired`); `Error::AdminAccessDenied` (`admin_access` is on and the user has no right to Loxone Config); and `Error::MfaRequired` (460–467: the user has Multi-Factor Authentication on, and this client cannot enter login codes). They report `ClientEvent::Closed`; anything else reconnects.

A rejected user name or password (`getjwt` answering 401, or 403 for a locked user) is `Error::CredentialsRejected`. On the first connect it fails `connect()`; after a session has run it is retried at `long_backoff_secs` only, since a login retried every few seconds is how a user gets locked out. A close frame during the handshake surfaces as `Error::ClosedByMiniserver` with its code, and gets the same treatment as on a running session. `Error::is_terminal()` and `Error::needs_long_backoff()` expose that classification.

Dropping a `LoxClient` without calling `stop()` requests the same shutdown — the supervisor releases the token and closes the socket — but `Drop` cannot await it. Prefer `stop()` where the `killtoken` matters.

`LoxClient::state()` returns a `ConnState` (`Closed`, `Connecting`, `Connected`, `Reconnecting`), read from an atomic byte so it never blocks the reader.

## Performance

> The `benches/` suite, `examples/capture` and `examples/parity` are local development tooling and are not part of this repository (see [Crate layout](#crate-layout)); the figures below are kept for context on the design decisions they informed, but the commands are not runnable against a fresh checkout.

`cargo bench` runs four criterion targets — `uuid`, `proto`, `crypto` and `hotpath`. The first three are synthetic; `hotpath` replays recorded Miniserver payloads and is skipped unless `benches/fixtures/` has been populated by `examples/capture`. Figures below are medians from a single run on `aarch64-apple-darwin`. **Read them as ratios, not absolutes**: the same suite varies by up to 2× between runs on this machine depending on thermal state, while the ratios within one run stay stable.

| Benchmark | Median |
|---|---|
| `uuid_format/format_macro_baseline` — the `format!` implementation that was replaced | 756 ns |
| `uuid_format/format_loxone` → `String` via hex LUT | 82.8 ns |
| `uuid_format/format_loxone_into` → reused `String` | 26.6 ns |
| `uuid_format/format_loxone_bytes` → `[u8; 35]` on the stack | 14.6 ns |
| `walk_values/slice_cast/1000` | 656 ns (1.52 Gelem/s) |
| `walk_values/chunks_exact/1000` — the copying walker it replaced | 958 ns (1.04 Gelem/s) |
| `walk_values/slice_cast/10000` vs `chunks_exact/10000` | 6.69 µs vs. 9.82 µs |
| `walk_texts/pad0/64` — 256 records | 380 ns |
| `walk_daytimers/100x10` | 971 ns |
| `walk_weather/100x10` | 1.15 µs |
| `parse_header/exact` | 4.9 ns |
| `salt_state_encrypt/short` — 50-byte command | 184 ns |
| `control_correlation/compare_wire` — the echo comparison the reader does | 7.4 ns |
| `control_correlation/decrypt_echo` — recovering the plaintext instead | 3.55 µs |
| `uuid_map_lookup` — 1000 lookups, raw key vs. formatted `String` key | 15.9 µs vs. 36.0 µs |

`salt_state_encrypt/short` was 5.56 µs until the encryption path was fused, which put it *behind* `pycryptodome` doing the same step (5.23 µs, of which 2.31 µs was `AES.new`) and meant none of the migration's gain came from the crypto. The `encrypt_stages` group splits the current figure so a regression stays attributable — these five are from a separate run and only comparable with each other:

| Stage | Median |
|---|---|
| `encrypt_stages/key_schedule` — an AES-256 expansion, what every command used to pay | 115 ns |
| `encrypt_stages/aes_only` — cloning the session's round keys, then CBC over six blocks | 17.2 ns |
| `encrypt_stages/b64` — `encode_slice` into the scratch buffer | 21.8 ns |
| `encrypt_stages/percent` — the Base64-specific encoder, including the output allocation | 97.9 ns |
| `encrypt_stages/percent_general_encoder` — `utf8_percent_encode(_, NON_ALPHANUMERIC)`, what it replaced | 160 ns |
| `encrypt_stages/total` | 186 ns |

Three changes account for the 30×, and the stage table says which mattered:

- The key schedule is expanded once per session and lives in `SessionKeys`. Per command that leaves a 240-byte memcpy of the round keys, which is why `aes_only` is a twentieth of `key_schedule`. The schedule dwarfed the encryption because a command is only a handful of blocks.
- The plaintext is written into a scratch buffer owned by `SaltState` (exclusively the writer task's, like the salt sequence itself), padded in place and encrypted in place. Five allocations per command became one: the output `String`.
- Only `+`, `/` and `=` of the Base64 alphabet need escaping, so the encoder copies the alphanumeric runs wholesale instead of walking every character through the general encoder's `Cow` iterator. That the two agree byte for byte on Base64 input is pinned by a test against `utf8_percent_encode` over random input.

Three baselines are kept in the suite on purpose, so the gains stay reproducible rather than anecdotal:

- `format_macro_baseline` is the pre-rewrite UUID formatter — roughly 9× slower than the LUT version and 50× slower than the stack-buffer form.
- `walk_values/chunks_exact` is the walker that copied each record's 16 + 8 bytes into stack arrays. Reinterpreting the payload as `&[ValueRecord]` in one checked cast and handing the callback a `&LoxoneUuid` borrowed from the frame buffer is 21–32 % faster, growing with table size. This is the hottest path in the client and was the last of the four walkers to get the treatment; daytimer and weather entries have been cast in place from the start.
- `control_correlation/decrypt_echo` is what the reader used to run on *every* type-0 answer: percent-decode, Base64 decode, AES-CBC and two allocations, purely to check that the answer's verb matched the waiting command. The writer already knows the exact `jdev/sys/enc/…` blob it sent, so the queue keeps a copy and compares — some 480× cheaper, with the decryption left as the fallback for an echo that does not match verbatim.

The cheapest formatting is none at all. `LoxoneUuid` implements `Hash` and `Eq` over the 16 raw wire bytes (hashed as two `u64` reads), so consumer state maps should be keyed on the UUID directly and format only at the boundary where a human or `LoxAPP3.json` is involved:

```rust
use loxwebsocket::LoxoneUuid;
use std::collections::HashMap;

let mut states: HashMap<LoxoneUuid, f64> = HashMap::new();
states.insert(LoxoneUuid::from_bytes([0u8; 16]), 21.5);
```

That is roughly half the cost of going through the string form, and swapping in a non-cryptographic hasher removes the remaining SipHash overhead on top — which is what `loxwebsocket::collect` does by default.

### Owned snapshots

Consumers that cannot hold a borrow across `.await` should use the `collect` helpers rather than building a map by hand, because the obvious implementation pays for two things it does not have to: a `String` allocation per record, and SipHash over a key that is already uniformly distributed.

```rust
use loxwebsocket::{collect_values, collect_values_by_name};

# let payload: &[u8] = &[];
let by_uuid = collect_values(payload);       // UuidMap<f64>, raw 16-byte key
let by_name = collect_values_by_name(payload); // UuidStrMap<f64>, inline 35-byte key
```

`LoxoneUuidStr` keeps the Loxone string form inside the map bucket instead of behind a pointer. On the recorded capture that is 4.5× faster than `HashMap<String, f64>` for value tables.

### Parity against the Python/Cython client

> As above, `examples/parity.rs`, `benches/parity_py.py` and `benches/compare.py` are local-only tooling, not part of this repository.

`examples/parity.rs` and `benches/parity_py.py` replay the same recorded capture through both implementations and `benches/compare.py` prints the verdict, failing if any Rust path that produces the same consumer artifact is slower than its Python counterpart:

```bash
set -a && source .env && set +a
cargo run --example capture --release          # record fixtures from a Miniserver
cargo run --example parity --release
uv run --with orjson python benches/parity_py.py
python benches/compare.py
```

Cost per message, replayed over the recorded message mix on `aarch64-apple-darwin`. Comparisons within ±5 % count as a tie, because the two sides are timed in separate processes:

| Message type | Consumer artifact | Rust | Python/Cython | Factor |
|---|---|---|---|---|
| 2 — values | map keyed by UUID string (identical artifact) | 604 ns | 2.88 µs | 4.8× |
| 2 — values | map keyed by raw UUID | 226 ns | 2.88 µs | 12.8× |
| 2 — values | streaming callback (no Python counterpart) | 67 ns | — | — |
| 3 — texts | map keyed by UUID string (identical artifact) | 704 ns | 1.49 µs | 2.1× |
| 3 — texts | map keyed by raw UUID | 536 ns | 1.49 µs | 2.8× |
| 3 — texts | streaming callback (no Python counterpart) | 65 ns | — | — |
| 0 — text/JSON | correlated answer handed to the caller | 57 ns | 58 ns | tie |
| 0 — text/JSON | unsolicited answer parsed as JSON | 157 ns | 286 ns | 1.8× |

Two things to keep in mind when reading these. The type-0 handoff is a tie because both sides are dominated by the same copy — but the Rust figure also includes the `LL.control` correlation scan, which the Python client does not perform at all; it resolves the pending future positionally. And the Python figures exclude `asyncio` dispatch: the real Python client spends a further 2.3 µs per type-2 message on the `await` chain and `create_task`, which for a small message is the bulk of its cost.

## Protocol notes (critical traps)

- `fastwebsockets`' `read_frame` and `write_frame` are **not cancel-safe**. `read_frame` consumes the frame header out of its persistent buffer before awaiting the payload, and `write_frame` is a plain `write_all`. Neither may ever appear as a `select!` arm — a single competing timer permanently desynchronises the stream. The reader loop runs inline with one terminal `timeout` as its only cancellation; the writer's `select!` arms merely decide *what* to send and the write is awaited outside.
- The socket must be split **before** the Loxone handshake. `FragmentCollector::into_inner()` hands back only the raw stream, so splitting later discards whatever the frame parser already buffered — after `enablebinstatusupdate` that is a full event table.
- The Miniserver answers **every** command, including fire-and-forget controls. Each outgoing command therefore registers a FIFO waiter (the fire-and-forget ones simply drop the receiver), otherwise an ack completes an unrelated `send_command`.
- WebSocket keyexchange Base64 must **not** be URI-encoded (unlike the HTTP `?sk=` parameter).
- Command encryption uses **ZeroBytePadding**, not PKCS#7; decrypt with `rstrip(0)`.
- Salt bookkeeping is **reset on every reconnect** — a stale `nextSalt/…` earns a spurious 401.
- Estimated headers (info bit 0) are skipped; an exact header always follows. The estimate is still useful as a lower bound for widening the read timeout.
- Type-0 `LL.code` / `LL.Code` casing is both accepted, and `LL.control` is scanned with a bounded byte scan rather than a JSON DOM — `data/LoxAPP3.json` arrives on the same path and is several megabytes.
- `getkey2` and `getvisusalt` return the same envelope shape; only the correlated command distinguishes them, so a `getkey2` answer must never feed the visu hash.

## Crate layout

```
src/
  lib.rs
  error.rs / metrics.rs / uuid.rs / sync.rs
  proto/          # header, value, text, daytimer, weather
  crypto/         # AES session (SessionKeys + SaltState), RSA wrap, HMAC
  auth/           # token lifecycle, getkey2/getjwt/authwithtoken commands, TokenStore
  client/
    mod.rs        # LoxClient façade, ConnectConfig
    connect.rs    # TCP/TLS + WebSocket upgrade, split_ws
    tls.rs        # TlsMode, Loxone Cloud verification, SPKI pinning
    http.rs       # cold-path GETs, ApiInfo
    io.rs         # supervisor: session loop, preflight, reconnect policy
    handshake.rs  # keyexchange, auth, enablebinstatusupdate
    reader.rs     # inline reader loop, event dispatch
    writer.rs     # write half, salt state, keepalive, shutdown
    pending.rs    # PendingQueue, LL.control correlation
    refresh.rs    # token refresh task
    state.rs      # shared state, liveness counters, token persistence hook
    keepalive.rs / reconnect.rs / visu.rs / handler.rs
examples/listen.rs
```

Not part of this repository (local-only, gitignored): `benches/` (criterion suites, parity harness), `refs/` (Loxone spec PDF, Python/Cython reference client), `scripts/`, `output/`, `examples/capture.rs`, `examples/parity.rs`.

## Known gaps

- **CloudDNS / Remote Connect is not implemented.** Finding a Miniserver by serial number through `connect.loxonecloud.com` (`GET /getip?snr=…`, which replaces the deprecated `dns.loxonecloud.com`) and connecting through the Remote Connect relay are missing. Only direct addresses work: a local IP or hostname, or a port-forwarded public one.
- **No Multi-Factor Authentication login and no required password change.** Both are detected and stop the client with a clear error (`MfaRequired`, `PasswordChangeRequired`), but entering a login code (`getjwt …?otp=`) or setting the new password (`jdev/sys/changepwdrequired`) is left to the Loxone app.
- No chain validation against the Loxone Root Certificate, and no hostname verification in the pin modes (see [TLS](#tls)).

## License

MIT
