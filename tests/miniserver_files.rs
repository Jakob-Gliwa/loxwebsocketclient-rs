//! Structure file, version and configuration against the fake Miniserver:
//! none of them may need the password once the session is up.

mod common;

use common::server::{STRUCTURE_FILE_BODY, STRUCTURE_VERSION};
use common::{FakeMiniserver, RecordingHandler};
use loxwebsocket::{Error, LoxClient};
use std::time::Duration;

async fn connected(fake: &FakeMiniserver) -> LoxClient<RecordingHandler> {
    let (handler, _events) = RecordingHandler::new();
    common::within(
        20,
        "the initial connect",
        LoxClient::connect(common::test_config(fake), handler),
    )
    .await
    .expect("connect")
}

#[tokio::test]
async fn structure_file_comes_over_the_websocket() {
    let fake = FakeMiniserver::start_default().await;
    let client = connected(&fake).await;
    let http_before = fake.state.http_gets().len();

    let body = client.structure_file().await.expect("structure file");
    assert_eq!(&body[..], STRUCTURE_FILE_BODY.as_bytes());
    // Nothing went over HTTP, so no credentials could have either.
    assert_eq!(fake.state.http_gets().len(), http_before);
    // Requested in plaintext, as the Miniserver serves no encrypted file request.
    assert!(
        fake.state
            .commands()
            .iter()
            .any(|c| c.cmd == "data/LoxAPP3.json"),
        "{:?}",
        fake.state.commands()
    );

    // The session is still in step after the estimated + exact header pair.
    assert_eq!(
        client.structure_version().await.expect("version"),
        STRUCTURE_VERSION
    );
    client.stop().await.expect("stop");
}

#[tokio::test]
async fn concurrent_file_requests_queue_rather_than_collide() {
    let fake = FakeMiniserver::start_default().await;
    let client = connected(&fake).await;
    let (a, b) = tokio::join!(client.structure_file(), client.structure_file());
    assert_eq!(&a.expect("first")[..], STRUCTURE_FILE_BODY.as_bytes());
    assert_eq!(&b.expect("second")[..], STRUCTURE_FILE_BODY.as_bytes());
    client.stop().await.expect("stop");
}

#[tokio::test]
async fn a_missing_file_is_an_error_and_the_session_carries_on() {
    let fake = FakeMiniserver::start_default().await;
    let client = connected(&fake).await;

    let err = client
        .fetch_file("data/missing.json")
        .await
        .expect_err("404");
    assert!(
        matches!(&err, Error::Protocol(msg) if msg.contains("404")),
        "{err:?}"
    );
    assert_eq!(
        client.structure_version().await.expect("version"),
        STRUCTURE_VERSION
    );
    client.stop().await.expect("stop");
}

/// From loxInFlux `filesystem_and_app_http200_ll_errors_report_status_and_endpoint`,
/// the app-file half: an XML LL refusal is no structure file.
#[tokio::test]
async fn an_xml_ll_refusal_for_a_file_is_an_error() {
    let fake = FakeMiniserver::start_default().await;
    let client = connected(&fake).await;
    let err = client
        .fetch_file("data/refused.json")
        .await
        .expect_err("refused");
    assert!(
        matches!(&err, Error::Protocol(msg) if msg.contains("403") && msg.contains("data/refused.json")),
        "{err:?}"
    );
    client.stop().await.expect("stop");
}

#[tokio::test]
async fn fetch_file_refuses_commands() {
    let fake = FakeMiniserver::start_default().await;
    let client = connected(&fake).await;
    for cmd in [
        "jdev/sps/io/x/On",
        "dev/fslist/prog/",
        "JDEV/sys/getjwt/x",
        "/Dev/sys/getjwt/x",
        "",
    ] {
        assert!(client.fetch_file(cmd).await.is_err(), "{cmd:?}");
    }
    client.stop().await.expect("stop");
}

#[tokio::test]
async fn token_authenticated_get_needs_no_password_and_a_fresh_key_per_call() {
    let fake = FakeMiniserver::start_default().await;
    fake.state
        .serve_prog_file("sps_0283_20261122212646.zip", b"zip bytes".to_vec());
    let client = connected(&fake).await;

    let listing = client
        .get_with_token("dev/fslist/prog/", Duration::from_secs(5), 1 << 20)
        .await
        .expect("listing with token");
    assert!(
        String::from_utf8_lossy(&listing).contains("sps_0283_20261122212646.zip"),
        "{listing:?}"
    );
    // A second call works too: each fetches a fresh one-time key.
    client
        .get_with_token("dev/fslist/prog/", Duration::from_secs(5), 1 << 20)
        .await
        .expect("second listing with a fresh key");

    // Without the token the fake refuses, so the token was what got us in.
    let err = client
        .http()
        .get("dev/fslist/prog/", None, Duration::from_secs(5), 1 << 20)
        .await
        .expect_err("no auth");
    assert!(
        matches!(err, Error::HttpStatus { status: 401, .. }),
        "{err:?}"
    );
    client.stop().await.expect("stop");
}

/// A refusal has to explain itself in one line: that line is what ends up in a
/// bug report. The page is the one firmware 17.3 sends.
#[tokio::test]
async fn a_refused_token_is_reported_with_its_rights_and_the_firmware() {
    let fake = FakeMiniserver::start_default().await;
    fake.state.answer_http(
        "dev/fslist/prog/",
        403,
        b"<html><head><title>error</title></head><body><errorcode>403</errorcode> \
          <errordetail>Forbidden</errordetail></body></html>",
    );
    let client = connected(&fake).await;
    let err = client
        .get_with_token("dev/fslist/prog/", Duration::from_secs(5), 1 << 20)
        .await
        .expect_err("refused");
    assert!(
        matches!(err, Error::HttpStatus { status: 403, .. }),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "HTTP status 403: GET /dev/fslist/prog/: \"error 403 Forbidden\" \
         [token rights: App (0x4); firmware: 15.2.11.4] \
         — this may need the Config right, which admin_access asks for"
    );
    client.stop().await.expect("stop");
}

/// Firmware 17.3 throttles `getkey`; that must not read like a protocol error.
#[tokio::test]
async fn a_throttled_getkey_is_reported_as_such() {
    let fake = FakeMiniserver::start_default().await;
    let client = connected(&fake).await;
    fake.state.answer_http(
        "jdev/sys/getkey",
        200,
        br#"{"LL":{"control":"dev/sys/getkey","value":"","Code":"429"}}"#,
    );
    let err = client
        .get_with_token("dev/fslist/prog/", Duration::from_secs(5), 1 << 20)
        .await
        .expect_err("throttled");
    assert!(
        matches!(err, Error::HttpStatus { status: 429, .. }),
        "{err:?}"
    );
    assert!(err.to_string().contains("jdev/sys/getkey"), "{err}");
    client.stop().await.expect("stop");
}

/// A bare LoxCC container around `xml`, LZ4 block mode, as firmware 17 writes.
#[cfg(feature = "config")]
fn loxcc(xml: &[u8]) -> Vec<u8> {
    let compressed = lz4_flex::block::compress(xml);
    let mut out = Vec::new();
    out.extend_from_slice(&0xaabb_cceeu32.to_le_bytes());
    out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    out.extend_from_slice(&(xml.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32fast::hash(xml).to_le_bytes());
    out.extend_from_slice(&compressed);
    out
}

/// The LL refusals a Miniserver serves with HTTP 200 (from loxInFlux's
/// `filesystem_and_app_http200_ll_errors_report_status_and_endpoint` and
/// loxMqttRelay's `an_error_body_served_with_200_is_reported_as_such`).
#[cfg(feature = "config")]
const LL_REFUSALS: [&[u8]; 4] = [
    br#"{"LL":{"Code":"403","value":"denied"}}"#,
    br#"{"LL":{"code":403,"value":"denied"}}"#,
    br#"<?xml version="1.0"?><LL Code="403" value="denied"/>"#,
    br#"{"LL":{"control":"dev/fsget","Code":"403"}}"#,
];

/// From loxMqttRelay `the_newest_configuration_is_downloaded_and_unwrapped`:
/// the listing also names an older deployment, which must not be fetched.
#[cfg(feature = "config")]
#[tokio::test]
async fn config_xml_lists_downloads_and_unpacks() {
    const XML: &[u8] =
        br#"<?xml version="1.0"?><ControlList><C Type="VirtualIn" Title="Test"/></ControlList>"#;
    let loxcc = loxcc(XML);

    let fake = FakeMiniserver::start_default().await;
    fake.state
        .serve_prog_file("sps_0283_20261122212646.LoxCC", loxcc);
    let client = connected(&fake).await;

    let xml = client.config_xml().await.expect("config xml");
    assert_eq!(xml, XML);
    let gets = fake.state.http_gets();
    assert!(gets.contains(&"dev/fslist/prog/".to_string()), "{gets:?}");
    assert!(
        gets.contains(&"dev/fsget/prog/sps_0283_20261122212646.LoxCC".to_string()),
        "{gets:?}"
    );
    client.stop().await.expect("stop");
}

/// From loxInFlux `malformed_utf8_xml_survives_loading`: real configurations
/// carry a BOM and the odd invalid byte; the XML comes back untouched.
#[cfg(feature = "config")]
#[tokio::test]
async fn config_xml_returns_the_bytes_untouched_even_if_not_utf8() {
    let xml = b"\xef\xbb\xbf<?xml version=\"1.0\"?>\r\n<C Title=\"K\xfcche\"/>\r\n".to_vec();
    let fake = FakeMiniserver::start_default().await;
    fake.state
        .serve_prog_file("sps_0283_20261122212646.LoxCC", loxcc(&xml));
    let client = connected(&fake).await;
    assert_eq!(client.config_xml().await.expect("config xml"), xml);
    client.stop().await.expect("stop");
}

/// From loxMqttRelay `a_listing_without_a_configuration_stops_the_sync`.
#[cfg(feature = "config")]
#[tokio::test]
async fn a_listing_without_a_configuration_stops_before_any_download() {
    let fake = FakeMiniserver::start_default().await;
    fake.state
        .override_listing(b"Emergency.LoxCC\r\nMusic.json\r\n");
    let client = connected(&fake).await;

    assert!(client.config_xml().await.is_err());
    let gets = fake.state.http_gets();
    assert!(
        !gets.iter().any(|g| g.starts_with("dev/fsget/")),
        "the download should not have happened: {gets:?}"
    );
    client.stop().await.expect("stop");
}

/// LL refusals behind HTTP 200 on the listing report status and endpoint,
/// and never the one-time hash.
#[cfg(feature = "config")]
#[tokio::test]
async fn an_ll_refusal_on_the_listing_reports_its_status() {
    for body in LL_REFUSALS {
        let fake = FakeMiniserver::start_default().await;
        fake.state.override_listing(body);
        let client = connected(&fake).await;
        let err = client.config_xml().await.expect_err("refused listing");
        let shown = err.to_string();
        assert!(
            matches!(err, Error::HttpStatus { status: 403, .. }),
            "{body:?}: {err:?}"
        );
        assert!(shown.contains("dev/fslist/prog/"), "lost endpoint: {shown}");
        assert!(!shown.contains("autht"), "leaked the hash: {shown}");
        client.stop().await.expect("stop");
    }
}

/// The same on the download itself.
#[cfg(feature = "config")]
#[tokio::test]
async fn an_ll_refusal_on_the_download_reports_its_status() {
    for body in LL_REFUSALS {
        let fake = FakeMiniserver::start_default().await;
        fake.state
            .serve_prog_file("sps_0283_20261122212646.zip", body.to_vec());
        let client = connected(&fake).await;
        let err = client.config_xml().await.expect_err("refused download");
        let shown = err.to_string();
        assert!(
            matches!(err, Error::HttpStatus { status: 403, .. }),
            "{body:?}: {err:?}"
        );
        assert!(
            shown.contains("dev/fsget/prog/sps_0283_20261122212646.zip"),
            "lost endpoint: {shown}"
        );
        assert!(!shown.contains("autht"), "leaked the hash: {shown}");
        client.stop().await.expect("stop");
    }
}
