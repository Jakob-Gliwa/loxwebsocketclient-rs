//! Login refusals and token metadata: how the client reacts to a rejected
//! password, a required password change and Multi-Factor Authentication, and
//! what it reports about the token it holds.

mod common;

use common::{Entry, FakeMiniserver, Rec, RecordingHandler};
use loxwebsocket::{ConnState, Error, LoxClient};
use std::time::{Duration, SystemTime};

async fn wait_sessions(fake: &FakeMiniserver, count: usize) {
    fake.state
        .wait_until(20, "another session", move |log| {
            log.iter()
                .filter(|entry| matches!(entry, Entry::SessionOpened { .. }))
                .count()
                >= count
        })
        .await;
}

#[tokio::test]
async fn token_info_reports_expiry_rights_and_the_password_flag() {
    let fake = FakeMiniserver::start_default().await;
    let (handler, _events) = RecordingHandler::new();
    let client = common::within(
        20,
        "connect",
        LoxClient::connect(common::test_config(&fake), handler),
    )
    .await
    .expect("connect");

    let info = client.token_info().expect("token info after connect");
    // The fake grants the permission it was asked for: App (4).
    assert_eq!(info.rights, Some(4));
    assert_eq!(info.unsecure_pass, Some(false));
    assert!(info.expires_at > SystemTime::now());
    assert_eq!(client.metrics().token_valid_until, Some(info.valid_until));

    client.stop().await.expect("stop");
}

#[tokio::test]
async fn a_rejected_password_fails_the_first_connect() {
    let fake = FakeMiniserver::start_default().await;
    fake.state.set_login_refusal(Some((401, None)));
    let (handler, _events) = RecordingHandler::new();
    let err = common::within(
        20,
        "connect",
        LoxClient::connect(common::test_config(&fake), handler),
    )
    .await
    .expect_err("401 on getjwt");
    assert!(
        matches!(err, Error::CredentialsRejected { code: 401 }),
        "{err:?}"
    );
}

/// The lockout this prevents: after a session has run, a password changed on
/// the Miniserver used to be retried every `connect_delay_secs`, each attempt a
/// failed login.
#[tokio::test]
async fn a_rejected_password_after_a_session_waits_the_long_backoff() {
    let fake = FakeMiniserver::start_default().await;
    let (handler, mut events) = RecordingHandler::new();
    let mut cfg = common::test_config(&fake);
    cfg.connect_delay_secs = 0;
    cfg.long_backoff_secs = 2;
    let client = common::within(20, "connect", LoxClient::connect(cfg, handler))
        .await
        .expect("connect");

    fake.state.set_reject_token(true);
    fake.state.set_login_refusal(Some((401, None)));
    fake.state.session(0).await.close(1000);
    common::wait_rec(&mut events, 15, |rec| {
        matches!(rec, Rec::ConnectionClosed(_))
    })
    .await;
    wait_sessions(&fake, 3).await;

    let refused = fake.state.session_opened_at(1).expect("session 1");
    let retried = fake.state.session_opened_at(2).expect("session 2");
    let gap = retried.duration_since(refused);
    assert!(
        gap >= Duration::from_millis(1_800),
        "a rejected password was retried after {gap:?}, expected the long backoff"
    );

    // Once the password is right again, the client gets back in on its own.
    fake.state.set_login_refusal(None);
    fake.state.set_reject_token(false);
    common::wait_rec(&mut events, 30, |rec| matches!(rec, Rec::Reconnected)).await;
    assert_eq!(client.state(), ConnState::Connected);

    let _ = common::within(15, "stop", client.stop()).await;
}

#[tokio::test]
async fn multi_factor_authentication_stops_the_client() {
    for code in [460u16, 462, 466, 467] {
        let fake = FakeMiniserver::start_default().await;
        fake.state.set_login_refusal(Some((code, None)));
        let (handler, _events) = RecordingHandler::new();
        let err = common::within(
            20,
            "connect",
            LoxClient::connect(common::test_config(&fake), handler),
        )
        .await
        .expect_err("login code required");
        assert!(
            matches!(err, Error::MfaRequired { code: c } if c == code),
            "{code}: {err:?}"
        );
        assert!(err.is_terminal());
        assert_eq!(fake.state.count("jdev/sys/getjwt"), 1, "{code}");
    }
}

/// Firmware 17.3: a required password change closes the session with 4004 and
/// then refuses every login, token or password, with reason
/// `pwdChangeRequired`. Only a person can change the password, so the client
/// stops — and keeps the token, which stays valid until then.
#[tokio::test]
async fn a_required_password_change_stops_the_client_and_keeps_the_token() {
    let fake = FakeMiniserver::start_default().await;
    let (handler, mut events) = RecordingHandler::new();
    let mut cfg = common::test_config(&fake);
    cfg.connect_delay_secs = 0;
    let client = common::within(20, "connect", LoxClient::connect(cfg, handler))
        .await
        .expect("connect");

    fake.state
        .set_login_refusal(Some((401, Some("pwdChangeRequired"))));
    fake.state.session(0).await.close(1000);
    common::wait_rec(&mut events, 20, |rec| matches!(rec, Rec::Closed)).await;

    assert_eq!(client.state(), ConnState::Closed);
    assert_eq!(fake.state.session_count(), 2, "no retry after the refusal");
    assert_eq!(
        fake.state.count("jdev/sys/getjwt"),
        1,
        "no password login after the token was refused"
    );
    assert!(client.token_info().is_some(), "the token was discarded");

    let _ = common::within(15, "stop", client.stop()).await;
}

#[tokio::test]
async fn a_required_password_change_fails_the_first_connect() {
    let fake = FakeMiniserver::start_default().await;
    fake.state
        .set_login_refusal(Some((401, Some("pwdChangeRequired"))));
    let (handler, _events) = RecordingHandler::new();
    let err = common::within(
        20,
        "connect",
        LoxClient::connect(common::test_config(&fake), handler),
    )
    .await
    .expect_err("password change required");
    assert!(matches!(err, Error::PasswordChangeRequired), "{err:?}");
}

/// The derived client UUID goes into `getjwt`, in the format the protocol
/// document gives, and differs between applications sharing a user.
#[tokio::test]
async fn getjwt_carries_a_derived_uuid_and_the_encoded_client_info() {
    let fake = FakeMiniserver::start_default().await;
    let (handler, _events) = RecordingHandler::new();
    let mut cfg = common::test_config(&fake);
    cfg.client_info = "my app/1".into();
    let expected_uuid = cfg.effective_client_uuid();
    assert_ne!(
        expected_uuid,
        loxwebsocket::ConnectConfig {
            client_info: "other app".into(),
            ..cfg.clone()
        }
        .effective_client_uuid()
    );
    let client = common::within(20, "connect", LoxClient::connect(cfg, handler))
        .await
        .expect("connect");

    let getjwt = fake
        .state
        .commands()
        .into_iter()
        .find(|c| c.label == "jdev/sys/getjwt")
        .expect("getjwt sent");
    // The answer carries the token: over ws:// it must not come back readable.
    assert!(getjwt.full, "getjwt went out as enc, not fenc");
    let auth_steps = fake.state.commands();
    assert!(
        auth_steps
            .iter()
            .filter(|c| c.label != "jdev/sys/getjwt")
            .all(|c| !c.full),
        "only commands whose answer carries a token need fenc"
    );
    let parts: Vec<&str> = getjwt.cmd.split('/').collect();
    assert_eq!(parts[6], expected_uuid, "{}", getjwt.cmd);
    assert_eq!(parts[7], "my%20app%2F1", "{}", getjwt.cmd);

    client.stop().await.expect("stop");
}

/// One token carries the admin rights and everything else.
#[tokio::test]
async fn admin_access_asks_for_the_rights_in_one_token() {
    let fake = FakeMiniserver::start_default().await;
    let (handler, _events) = RecordingHandler::new();
    let mut cfg = common::test_config(&fake);
    cfg.admin_access = true;
    let client = common::within(20, "connect", LoxClient::connect(cfg, handler))
        .await
        .expect("connect");

    // App | Config, and the Admin | SysWS that come with it.
    assert_eq!(client.token_info().and_then(|t| t.rights), Some(0x10d));
    assert_eq!(fake.state.count("jdev/sys/getjwt"), 1);
    client.stop().await.expect("stop");
}

/// The failure belongs at the login, with its reason, and not at a download
/// much later. The token the Miniserver issued anyway must not stay behind.
#[tokio::test]
async fn admin_access_without_admin_rights_fails_the_first_connect() {
    let fake = FakeMiniserver::start_default().await;
    fake.state.set_user_is_admin(false);
    let (handler, _events) = RecordingHandler::new();
    let mut cfg = common::test_config(&fake);
    cfg.admin_access = true;
    let err = common::within(20, "connect", LoxClient::connect(cfg, handler))
        .await
        .expect_err("no admin rights");
    assert!(matches!(err, Error::AdminAccessDenied), "{err:?}");
    assert_eq!(fake.state.tokens_issued(), 1);
    assert_eq!(fake.state.killed_tokens().len(), 1);
}

#[tokio::test]
async fn a_user_without_admin_rights_connects_when_none_are_asked_for() {
    let fake = FakeMiniserver::start_default().await;
    fake.state.set_user_is_admin(false);
    let (handler, _events) = RecordingHandler::new();
    let client = common::within(
        20,
        "connect",
        LoxClient::connect(common::test_config(&fake), handler),
    )
    .await
    .expect("connect");
    client.stop().await.expect("stop");
}

/// When the rights go away later, a new token is tried once, and then the
/// client stops instead of retrying.
#[tokio::test]
async fn losing_the_admin_rights_stops_the_client() {
    let fake = FakeMiniserver::start_default().await;
    let (handler, mut events) = RecordingHandler::new();
    let mut cfg = common::test_config(&fake);
    cfg.admin_access = true;
    cfg.connect_delay_secs = 0;
    let client = common::within(20, "connect", LoxClient::connect(cfg, handler))
        .await
        .expect("connect");

    fake.state.set_user_is_admin(false);
    fake.state.session(0).await.close(1000);
    common::wait_rec(&mut events, 20, |rec| matches!(rec, Rec::Closed)).await;
    assert_eq!(client.state(), ConnState::Closed);
    assert_eq!(fake.state.session_count(), 2);
    assert_eq!(fake.state.count("jdev/sys/getjwt"), 2);

    let _ = common::within(15, "stop", client.stop()).await;
}
