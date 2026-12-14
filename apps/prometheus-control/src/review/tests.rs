use axum::{http::StatusCode, routing::post, Json, Router};
use control_protocol::ApprovalPayload;
use domain::{ApprovalId, ScopeSnapshotId};
use tokio::net::TcpListener;

use super::*;

const KEY: &[u8] = b"review-key-0123456789abcdef0123456789";
const NONCE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OPERATION: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const ANALYST: i64 = 555;
const CHAT: i64 = -1001;

fn desk() -> (ReviewDesk, mpsc::Receiver<ReviewPrompt>) {
    ReviewDesk::new(
        "review-key".into(),
        KEY.to_vec(),
        parse_reviewers("analyst-1:555:-1001,analyst-2:777:-1001").unwrap(),
    )
    .unwrap()
}

fn payload(id: &str, issued_at: u64) -> ApprovalPayload {
    ApprovalPayload {
        approval_id: ApprovalId(id.into()),
        scope_snapshot_id: ScopeSnapshotId("lab-1".into()),
        nonce: NONCE.into(),
        operation_hash: OPERATION.into(),
        issued_at,
        ttl_seconds: 300,
    }
}

#[test]
fn prompts_carry_an_opaque_button_and_never_the_nonce() {
    let (desk, mut prompts) = desk();
    desk.register(payload("ap-1", 100), 101).unwrap();
    let prompt = prompts.try_recv().unwrap();
    assert!(prompt.callback_data.starts_with(CALLBACK_PREFIX));
    assert!(
        prompt.callback_data.len() <= 64,
        "Telegram callback_data limit"
    );
    let text = prompt.render(101);
    for leaked in [NONCE, &prompt.callback_data[CALLBACK_PREFIX.len()..]] {
        assert!(
            !text.contains(leaked) && !prompt.callback_data.contains(NONCE),
            "{leaked}"
        );
    }
    assert!(text.contains("ap-1") && text.contains("Expira em 5 min"));
}

#[test]
fn registration_rejects_invalid_expired_duplicate_and_overflow() {
    let (desk, _prompts) = desk();
    let mut bad = payload("ap-1", 100);
    bad.nonce = "short".into();
    assert_eq!(desk.register(bad, 101), Err(RegisterError::Invalid));
    let mut long = payload("ap-1", 100);
    long.ttl_seconds = 3_601;
    assert_eq!(desk.register(long, 101), Err(RegisterError::Invalid));
    assert_eq!(
        desk.register(payload("ap-1", 100), 400),
        Err(RegisterError::Expired)
    );
    assert_eq!(
        desk.register(payload("ap-1", 100), 99),
        Err(RegisterError::Expired)
    );
    desk.register(payload("ap-1", 100), 101).unwrap();
    assert_eq!(
        desk.register(payload("ap-1", 100), 102),
        Err(RegisterError::Duplicate)
    );

    // The prompt queue bounds how many approvals wait for Telegram.
    let (bounded, _prompts) = self::desk();
    let mut accepted = 0;
    for n in 0..100 {
        if bounded
            .register(payload(&format!("ap-{n}"), 100), 101)
            .is_ok()
        {
            accepted += 1;
        }
    }
    assert!(accepted <= MAX_PENDING_REVIEWS && accepted == bounded.pending_count());
}

#[test]
fn only_the_listed_reviewer_in_their_chat_gets_a_signed_confirmation() {
    let (desk, mut prompts) = desk();
    desk.register(payload("ap-1", 100), 101).unwrap();
    let data = prompts.try_recv().unwrap().callback_data;

    assert_eq!(
        desk.confirm(&data, 999, CHAT, 110).err(),
        Some(CallbackError::NotReviewer)
    );
    assert_eq!(
        desk.confirm(&data, ANALYST, -2002, 110).err(),
        Some(CallbackError::WrongChat)
    );
    assert_eq!(
        desk.confirm("approve:forged", ANALYST, CHAT, 110).err(),
        Some(CallbackError::Unknown)
    );
    assert_eq!(
        desk.confirm("other:x", ANALYST, CHAT, 110).err(),
        Some(CallbackError::Unknown)
    );

    let envelope = desk.confirm(&data, ANALYST, CHAT, 110).unwrap();
    assert!(envelope.verify(KEY).is_ok());
    assert_eq!(envelope.key_id, "review-key");
    let ControlEvent::ReviewConfirmed(confirmation) = envelope.payload else {
        panic!("not a confirmation");
    };
    assert_eq!(confirmation.reviewer_id, "analyst-1");
    assert_eq!(confirmation.chat_id, CHAT);
    assert_eq!(confirmation.nonce, NONCE);
    assert_eq!(confirmation.issued_at, 110);

    // A second reviewer can still press while the worker has not answered; settle removes it.
    assert!(desk.confirm(&data, 777, CHAT, 111).is_ok());
    desk.settle(&data);
    assert_eq!(
        desk.confirm(&data, ANALYST, CHAT, 112).err(),
        Some(CallbackError::Unknown)
    );
}

#[test]
fn expired_presses_are_refused_and_forgotten() {
    let (desk, mut prompts) = desk();
    desk.register(payload("ap-1", 100), 101).unwrap();
    let data = prompts.try_recv().unwrap().callback_data;
    assert_eq!(
        desk.confirm(&data, ANALYST, CHAT, 400).err(),
        Some(CallbackError::Expired)
    );
    assert_eq!(desk.pending_count(), 0);
}

#[test]
fn settings_are_validated() {
    for bad in [
        "",
        "analyst-1:555",
        "analyst 1:555:-1",
        "analyst-1:x:-1",
        "a:0:-1",
        "a:1:-1:extra",
    ] {
        assert!(parse_reviewers(bad).is_err(), "{bad}");
    }
    assert!(ReviewDesk::new("k".into(), b"short".to_vec(), vec![("a".into(), 1, 1)]).is_err());
    assert!(ReviewDesk::new("k".into(), KEY.to_vec(), vec![]).is_err());
    for url in [
        "http://worker.example.test",
        "https://u:p@worker.test",
        "https://w.test/?x=1",
        "ftp://w.test",
    ] {
        assert!(WorkerReviewClient::new(url).is_err(), "{url}");
    }
    assert!(WorkerReviewClient::new("https://worker.tailnet.test").is_ok());
}

async fn fake_worker(status: StatusCode, body: serde_json::Value) -> String {
    let app = Router::new().route(
        "/v1/review/confirm",
        post(move || {
            let body = body.clone();
            async move { (status, Json(body)) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{address}")
}

#[tokio::test]
async fn delivery_maps_worker_answers() {
    let (desk, mut prompts) = desk();
    desk.register(payload("ap-1", 100), 101).unwrap();
    let data = prompts.try_recv().unwrap().callback_data;
    let envelope = desk.confirm(&data, ANALYST, CHAT, 110).unwrap();

    for (status, body, expected) in [
        (
            StatusCode::OK,
            serde_json::json!({"consumed": true}),
            Delivery::Consumed,
        ),
        (
            StatusCode::CONFLICT,
            serde_json::json!({"consumed": false, "error": "not_pending"}),
            Delivery::Refused("not_pending".into()),
        ),
        (
            StatusCode::CONFLICT,
            serde_json::json!({"error": "<b>Injected</b>"}),
            Delivery::Refused("refused".into()),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({}),
            Delivery::Unavailable,
        ),
        (
            StatusCode::FOUND,
            serde_json::json!({}),
            Delivery::Unavailable,
        ),
    ] {
        let client = WorkerReviewClient::new(&fake_worker(status, body).await).unwrap();
        assert_eq!(client.deliver(&envelope).await, expected);
    }
    let unreachable = WorkerReviewClient::new("http://127.0.0.1:1").unwrap();
    assert_eq!(unreachable.deliver(&envelope).await, Delivery::Unavailable);
    assert!(!Delivery::Unavailable.is_final() && Delivery::Consumed.is_final());
    // Identity, chat and clock refusals leave the approval pending for another reviewer.
    for reason in [
        "reviewer_not_allowed",
        "wrong_chat",
        "outside_time_window",
        "refused",
    ] {
        assert!(!Delivery::Refused(reason.into()).is_final(), "{reason}");
    }
    for reason in [
        "not_pending",
        "expired",
        "stale_snapshot",
        "unknown_approval",
    ] {
        assert!(Delivery::Refused(reason.into()).is_final(), "{reason}");
    }
}

#[test]
fn pending_state_follows_settlement_and_expiry() {
    let (desk, mut prompts) = desk();
    desk.register(payload("ap-1", 100), 101).unwrap();
    let data = prompts.try_recv().unwrap().callback_data;
    assert!(desk.is_pending(&data, 101));
    assert!(!desk.is_pending(&data, 400), "expired");
    assert!(!desk.is_pending("approve:unknown", 101));
    desk.settle(&data);
    assert!(!desk.is_pending(&data, 101));
}
