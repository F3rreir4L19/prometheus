//! M5b end to end on the worker side: the approval is announced to a control plane, and the
//! confirmation built from that announcement is consumed once through the loopback review API.

use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{ensure, Context, Result};
use axum::{body::Bytes, http::StatusCode, routing::post, Router};
use control_protocol::{
    ControlEvent, EventBatch, EventsRequest, ReviewConfirmation, SignedEnvelope,
};
use serde_json::Value;

const CONTROL_KEY: &str = "control-key-0123456789abcdef0123456789";
const REVIEW_KEY: &str = "review-key-0123456789abcdef01234567890";
const OPERATION: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn worker() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_prometheus-worker"));
    command
        .env("PROMETHEUS_WORKER_ID", "worker-1")
        .env("PROMETHEUS_CONTROL_KEY_ID", "control-key")
        .env("PROMETHEUS_CONTROL_KEY", CONTROL_KEY)
        .env("PROMETHEUS_REVIEW_KEY_ID", "review-key")
        .env("PROMETHEUS_REVIEW_KEY", REVIEW_KEY);
    command
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(name)
}

fn json(output: &Output) -> Result<Value> {
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn seed(db: &Path) -> Result<()> {
    json(
        &worker()
            .args(["publish-scope", "--scope"])
            .arg(fixture("lab-passive-scope.yaml"))
            .arg("--db")
            .arg(db)
            .output()?,
    )?;
    json(
        &worker()
            .args(["passive-sync", "--scope"])
            .arg(fixture("lab-passive-scope.yaml"))
            .arg("--db")
            .arg(db)
            .arg("--inventory")
            .arg(fixture("passive-domains.txt"))
            .args(["--run-key", "seed", "--observed-at", "10"])
            .output()?,
    )?;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display())).await?;
    sqlx::query(
        "INSERT INTO candidate_findings (id, program_id, asset_id, finding_type, state, created_at, triage_version)
         SELECT 'cand', program_id, id, 'new_asset', 'candidate', 11, 'none' FROM assets LIMIT 1",
    )
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO reviews (id, program_id, candidate_id, reviewer_id, verdict, reviewed_at)
         SELECT 'rev', program_id, 'cand', 'analyst-1', 'approve_for_validation', 12 FROM candidate_findings",
    )
    .execute(&pool)
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn announced_approval_is_confirmed_once_over_http() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("review.sqlite");
    seed(&db).await?;

    // A control plane stand-in that keeps what the worker announces.
    let announced: Arc<Mutex<Option<SignedEnvelope>>> = Arc::default();
    let store = announced.clone();
    let control = Router::new().route(
        "/v1/worker-events",
        post(move |body: Bytes| {
            let store = store.clone();
            async move {
                *store.lock().unwrap_or_else(|e| e.into_inner()) =
                    serde_json::from_slice(&body).ok();
                StatusCode::NO_CONTENT
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let control_url = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, control).await });

    let issue = {
        let db = db.clone();
        tokio::task::spawn_blocking(move || {
            worker()
                .args(["approval", "--db"])
                .arg(&db)
                .args(["issue", "--program", "lab-inventory", "--review", "rev"])
                .args(["--operation-hash", OPERATION, "--control-url", &control_url])
                .output()
        })
        .await??
    };
    let ticket = json(&issue)?;
    let envelope = announced
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .context("the worker announced the approval")?;
    envelope.verify(CONTROL_KEY.as_bytes())?;
    let ControlEvent::ReviewRequested(request) = envelope.payload else {
        anyhow::bail!("announcement is a review request");
    };
    assert_eq!(request.approval_id.0, ticket["approval_id"]);
    assert_eq!(request.nonce, ticket["nonce"]);

    let reviewers = dir.path().join("reviewers.yaml");
    std::fs::write(
        &reviewers,
        "reviewers:\n  - { id: analyst-1, chat_id: -1001 }\n",
    )?;
    let mut child = worker()
        .args(["serve-review", "--db"])
        .arg(&db)
        .arg("--reviewers")
        .arg(&reviewers)
        .args(["--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()?;
    let mut line = String::new();
    BufReader::new(child.stdout.take().context("stdout")?).read_line(&mut line)?;
    let _server = Server(child);
    let address: Value = serde_json::from_str(&line)?;
    let endpoint = format!(
        "http://{}/v1/review/confirm",
        address["listening"].as_str().unwrap_or_default()
    );

    let confirmation = |key: &str, chat_id: i64| {
        SignedEnvelope::sign(
            "review-key".into(),
            ControlEvent::ReviewConfirmed(ReviewConfirmation {
                approval_id: request.approval_id.clone(),
                scope_snapshot_id: request.scope_snapshot_id.clone(),
                nonce: request.nonce.clone(),
                operation_hash: request.operation_hash.clone(),
                reviewer_id: "analyst-1".into(),
                chat_id,
                issued_at: now(),
            }),
            key.as_bytes(),
        )
    };
    let client = reqwest::Client::new();
    let post = |envelope: SignedEnvelope| {
        let client = client.clone();
        let endpoint = endpoint.clone();
        async move {
            let response = client.post(&endpoint).json(&envelope).send().await?;
            let status = response.status().as_u16();
            anyhow::Ok((status, response.json::<Value>().await?))
        }
    };

    let (status, body) = post(confirmation(CONTROL_KEY, -1001)?).await?;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_signature"))
    );
    let (status, body) = post(confirmation(REVIEW_KEY, -2002)?).await?;
    assert_eq!((status, body["error"].as_str()), (409, Some("wrong_chat")));
    let (status, body) = post(confirmation(REVIEW_KEY, -1001)?).await?;
    assert_eq!((status, body["consumed"].as_bool()), (200, Some(true)));
    let (status, body) = post(confirmation(REVIEW_KEY, -1001)?).await?;
    assert_eq!((status, body["error"].as_str()), (409, Some("not_pending")));

    let oversized = client
        .post(&endpoint)
        .body(vec![b'{'; 64 * 1024])
        .send()
        .await?;
    assert_eq!(oversized.status().as_u16(), 413);

    // Each confirmation that reached the ledger wrote an attempt and is counted (ADR 0011). The
    // forged and oversized ones never touched the database.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display())).await?;
    let counts: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT operation, SUM(committed), SUM(failed) FROM write_outcomes
         WHERE operation LIKE 'approval-%' GROUP BY operation ORDER BY operation",
    )
    .fetch_all(&pool)
    .await?;
    assert_eq!(
        counts,
        [
            ("approval-confirm".to_owned(), 3, 0),
            ("approval-issue".to_owned(), 1, 0)
        ]
    );
    Ok(())
}

#[test]
fn the_review_api_only_listens_on_loopback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let reviewers = dir.path().join("reviewers.yaml");
    std::fs::write(&reviewers, "reviewers: []\n")?;
    let output = worker()
        .args(["serve-review", "--db"])
        .arg(dir.path().join("db.sqlite"))
        .arg("--reviewers")
        .arg(&reviewers)
        .args(["--listen", "0.0.0.0:0"])
        .output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("loopback"));
    Ok(())
}

/// ADR 0016: the senders deliver over loopback and a signed request collects what they left.
#[tokio::test(flavor = "multi_thread")]
async fn queued_events_are_collected_with_a_signed_request() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("relay.sqlite");
    seed(&db).await?;
    let reviewers = dir.path().join("reviewers.yaml");
    std::fs::write(&reviewers, "reviewers: []\n")?;
    let mut child = worker()
        .args(["serve-review", "--db"])
        .arg(&db)
        .arg("--reviewers")
        .arg(&reviewers)
        .args(["--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()?;
    let mut line = String::new();
    BufReader::new(child.stdout.take().context("stdout")?).read_line(&mut line)?;
    let _server = Server(child);
    let address: Value = serde_json::from_str(&line)?;
    let origin = format!(
        "http://{}",
        address["listening"].as_str().unwrap_or_default()
    );

    let sent = worker()
        .args(["heartbeat", "--once", "--control-url", &origin])
        .output()?;
    ensure!(
        sent.status.success(),
        "{}",
        String::from_utf8_lossy(&sent.stderr)
    );
    let ticket = json(
        &worker()
            .args(["approval", "--db"])
            .arg(&db)
            .args(["issue", "--program", "lab-inventory", "--review", "rev"])
            .args(["--operation-hash", OPERATION, "--control-url", &origin])
            .output()?,
    )?;

    let client = reqwest::Client::new();
    let collect = |key: &str, sequence: u64, delivered: Vec<String>| {
        let request = SignedEnvelope::sign(
            "control-key".into(),
            ControlEvent::EventsRequested(EventsRequest {
                worker_id: "worker-1".into(),
                issued_at: now(),
                sequence,
                delivered,
            }),
            key.as_bytes(),
        );
        let call = client.post(format!("{origin}/v1/worker-events/collect"));
        async move { anyhow::Ok(call.json(&request?).send().await?) }
    };
    assert_eq!(collect(REVIEW_KEY, 1, vec![]).await?.status().as_u16(), 401);
    let batch: EventBatch = collect(CONTROL_KEY, 2, vec![]).await?.json().await?;
    let [heartbeat, review] = batch.events.as_slice() else {
        anyhow::bail!("expected a heartbeat and a review request");
    };
    for event in [heartbeat, review] {
        event.verify(CONTROL_KEY.as_bytes())?;
    }
    assert!(matches!(heartbeat.payload, ControlEvent::Heartbeat(_)));
    let ControlEvent::ReviewRequested(request) = &review.payload else {
        anyhow::bail!("expected a review request");
    };
    assert_eq!(request.approval_id.0, ticket["approval_id"]);

    let delivered = batch.events.iter().map(|e| e.signature.clone()).collect();
    let batch: EventBatch = collect(CONTROL_KEY, 3, delivered).await?.json().await?;
    assert!(batch.events.is_empty());
    Ok(())
}

#[test]
fn the_relay_refuses_a_partial_control_configuration() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let reviewers = dir.path().join("reviewers.yaml");
    std::fs::write(&reviewers, "reviewers: []\n")?;
    let output = worker()
        .env_remove("PROMETHEUS_CONTROL_KEY")
        .args(["serve-review", "--db"])
        .arg(dir.path().join("db.sqlite"))
        .arg("--reviewers")
        .arg(&reviewers)
        .args(["--listen", "127.0.0.1:0"])
        .output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing control signing key"));
    Ok(())
}
