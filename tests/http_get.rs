//! `HttpClient::get` against the fake Miniserver: the path applications use to
//! fetch files such as `data/LoxAPP3.json` without an HTTP client of their own.

mod common;

use common::server::{BIG_BODY_BYTES, STRUCTURE_FILE_BODY};
use common::{FakeMiniserver, RecordingHandler, TEST_PASSWORD, TEST_USER};
use loxwebsocket::client::Endpoints;
use loxwebsocket::{Error, HttpClient, LoxClient, TlsContext, TlsMode};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);
const CREDS: Option<(&str, &str)> = Some((TEST_USER, TEST_PASSWORD));

fn standalone_client(fake: &FakeMiniserver) -> HttpClient {
    let endpoints = Endpoints::from_loxone_url(&fake.url()).expect("endpoints");
    let tls = TlsContext::new(TlsMode::WebPki).expect("tls context");
    HttpClient::new(&endpoints, tls)
}

#[tokio::test]
async fn fetches_a_file_with_basic_auth() {
    let fake = FakeMiniserver::start_default().await;
    let http = standalone_client(&fake);

    let body = http
        .get("data/LoxAPP3.json", CREDS, TIMEOUT, 1 << 20)
        .await
        .expect("structure file");
    assert_eq!(&body[..], STRUCTURE_FILE_BODY.as_bytes());

    // A leading slash names the same resource.
    let again = http
        .get("/data/LoxAPP3.json", CREDS, TIMEOUT, 1 << 20)
        .await
        .expect("structure file with leading slash");
    assert_eq!(body, again);
    assert_eq!(
        fake.state.http_gets(),
        vec!["data/LoxAPP3.json", "data/LoxAPP3.json"]
    );
}

#[tokio::test]
async fn missing_credentials_surface_the_status() {
    let fake = FakeMiniserver::start_default().await;
    let err = standalone_client(&fake)
        .get("data/LoxAPP3.json", None, TIMEOUT, 1 << 20)
        .await
        .expect_err("401 without credentials");
    assert!(
        matches!(err, Error::HttpStatus { status: 401, .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn redirects_are_reported_not_followed() {
    let fake = FakeMiniserver::start_default().await;
    let err = standalone_client(&fake)
        .get("test/redirect", CREDS, TIMEOUT, 1 << 20)
        .await
        .expect_err("302 is an error");
    match err {
        Error::HttpStatus { status, message } => {
            assert_eq!(status, 302);
            assert!(
                message.contains("http://elsewhere.example/target"),
                "{message}"
            );
        }
        other => panic!("expected HttpStatus, got {other:?}"),
    }
    // Exactly one request: nothing went after the Location.
    assert_eq!(fake.state.http_gets(), vec!["test/redirect"]);
}

#[tokio::test]
async fn bodies_over_the_cap_are_refused() {
    let fake = FakeMiniserver::start_default().await;
    let http = standalone_client(&fake);

    let err = http
        .get("test/big", CREDS, TIMEOUT, BIG_BODY_BYTES - 1)
        .await
        .expect_err("one byte over the cap");
    assert!(
        matches!(&err, Error::Http(msg) if msg.contains("exceeds")),
        "{err:?}"
    );

    let body = http
        .get("test/big", CREDS, TIMEOUT, BIG_BODY_BYTES)
        .await
        .expect("exactly at the cap");
    assert_eq!(body.len(), BIG_BODY_BYTES);
}

#[tokio::test]
async fn unknown_paths_are_404() {
    let fake = FakeMiniserver::start_default().await;
    let err = standalone_client(&fake)
        .get("does/not/exist", CREDS, TIMEOUT, 1 << 20)
        .await
        .expect_err("404");
    assert!(
        matches!(err, Error::HttpStatus { status: 404, .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_connected_client_hands_out_its_http_client() {
    let fake = FakeMiniserver::start_default().await;
    let (handler, _events) = RecordingHandler::new();
    let client = common::within(
        20,
        "the initial connect",
        LoxClient::connect(common::test_config(&fake), handler),
    )
    .await
    .expect("connect");

    let body = client
        .http()
        .get("data/LoxAPP3.json", CREDS, TIMEOUT, 1 << 20)
        .await
        .expect("structure file through the session's client");
    assert_eq!(&body[..], STRUCTURE_FILE_BODY.as_bytes());

    client.stop().await.expect("stop");
}
