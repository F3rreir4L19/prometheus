//! M5a end to end: issue through the CLI, confirm with a signed envelope, refuse forgeries.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{ensure, Result};
use control_protocol::{ControlEvent, Heartbeat, ReviewConfirmation, SignedEnvelope};
use domain::{ApprovalId, ScopeSnapshotId};
use serde_json::Value;

const KEY: &[u8] = b"review-key-0123456789abcdef0123456789";
const OPERATION: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn worker() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_prometheus-worker"));
    command.env("PROMETHEUS_REVIEW_KEY_ID", "review-key").env(
        "PROMETHEUS_REVIEW_KEY",
        std::str::from_utf8(KEY).unwrap_or_default(),
    );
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

fn envelope(
    ticket: &Value,
    chat_id: i64,
    issued_at: u64,
    key_id: &str,
    key: &[u8],
) -> Result<SignedEnvelope> {
    let field = |name: &str| ticket[name].as_str().unwrap_or_default().to_owned();
    Ok(SignedEnvelope::sign(
        key_id.to_owned(),
        ControlEvent::ReviewConfirmed(ReviewConfirmation {
            approval_id: ApprovalId(field("approval_id")),
            scope_snapshot_id: ScopeSnapshotId(field("scope_snapshot_id")),
            nonce: field("nonce"),
            operation_hash: field("operation_hash"),
            reviewer_id: "analyst-1".into(),
            chat_id,
            issued_at,
        }),
        key,
    )?)
}

#[test]
fn signed_confirmations_consume_once_and_forgeries_fail() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("review.sqlite");
    json(
        &worker()
            .args(["publish-scope", "--scope"])
            .arg(fixture("lab-passive-scope.yaml"))
            .arg("--db")
            .arg(&db)
            .output()?,
    )?;
    json(
        &worker()
            .args(["passive-sync", "--scope"])
            .arg(fixture("lab-passive-scope.yaml"))
            .arg("--db")
            .arg(&db)
            .arg("--inventory")
            .arg(fixture("passive-domains.txt"))
            .args(["--run-key", "seed", "--observed-at", "10"])
            .output()?,
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display())).await?;
            sqlx::query(
                "INSERT INTO candidate_findings (id, program_id, asset_id, finding_type, state, created_at, triage_version)
                 SELECT 'cand', program_id, id, 'new_asset', 'human_review_required', 11, 'none' FROM assets LIMIT 1",
            )
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO reviews (id, program_id, candidate_id, reviewer_id, verdict, reviewed_at)
                 SELECT 'rev', program_id, 'cand', 'analyst-1', 'approve_for_validation', 12 FROM candidate_findings",
            )
            .execute(&pool)
            .await?;
            anyhow::Ok(())
        })?;

    let ticket = json(
        &worker()
            .args(["approval", "--db"])
            .arg(&db)
            .args([
                "issue",
                "--program",
                "lab-inventory",
                "--review",
                "rev",
                "--operation-hash",
                OPERATION,
            ])
            .output()?,
    )?;
    let reviewers = dir.path().join("reviewers.yaml");
    std::fs::write(
        &reviewers,
        "reviewers:\n  - { id: analyst-1, chat_id: 1001 }\n",
    )?;

    let confirm = |envelope: &SignedEnvelope| -> Result<Output> {
        let path = dir.path().join("envelope.json");
        std::fs::write(&path, serde_json::to_vec(envelope)?)?;
        Ok(worker()
            .args(["approval", "--db"])
            .arg(&db)
            .args(["confirm", "--envelope"])
            .arg(&path)
            .arg("--reviewers")
            .arg(&reviewers)
            .output()?)
    };

    // Forgeries are refused before the database: wrong key, wrong key ID, tampered payload,
    // another event type, a confirmation outside the time window.
    let mut tampered = envelope(&ticket, 1001, now(), "review-key", KEY)?;
    if let ControlEvent::ReviewConfirmed(confirmation) = &mut tampered.payload {
        confirmation.chat_id = 9999;
    }
    let heartbeat = SignedEnvelope::sign(
        "review-key".into(),
        ControlEvent::Heartbeat(Heartbeat {
            worker_id: "w".into(),
            issued_at: now(),
            sequence: 1,
        }),
        KEY,
    )?;
    for forged in [
        envelope(
            &ticket,
            1001,
            now(),
            "review-key",
            b"another-key-0123456789abcdef01234567",
        )?,
        envelope(&ticket, 1001, now(), "other-key", KEY)?,
        tampered,
        heartbeat,
        envelope(&ticket, 1001, now() - 600, "review-key", KEY)?,
    ] {
        assert!(!confirm(&forged)?.status.success());
    }
    // A validly signed confirmation from the wrong chat reaches the ledger and is refused.
    let wrong_chat = confirm(&envelope(&ticket, 1002, now(), "review-key", KEY)?)?;
    assert!(!wrong_chat.status.success());
    let refused: Value = serde_json::from_slice(&wrong_chat.stdout)?;
    assert_eq!(refused["error"], "wrong_chat");

    let accepted = json(&confirm(&envelope(
        &ticket,
        1001,
        now(),
        "review-key",
        KEY,
    )?)?)?;
    assert_eq!(accepted["consumed"], true);
    assert_eq!(accepted["approval"]["review_id"], "rev");

    let replay = confirm(&envelope(&ticket, 1001, now(), "review-key", KEY)?)?;
    assert!(!replay.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&replay.stdout)?["error"],
        "not_pending"
    );
    Ok(())
}
