//! M5 acceptance and issue #12: replay, wrong chat, expiry, diverging hash and stale snapshot fail;
//! two concurrent confirmations consume once.

#![allow(clippy::expect_used)]

use domain::CollectionCompleteness;
use scope_engine::ScopeEngine;
use sqlx::SqlitePool;
use storage::{
    consume_approval, issue_approval, open_local, publish_reviewed_scope, record_passive_run,
    ApprovalTicket, Confirmation, ConfirmationError, IssueApproval, PassiveRunInput,
    ReviewerAllowlist, StorageError,
};

const OPERATION: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn revision(id: &str, previous: Option<&str>, expires_at: u64) -> anyhow::Result<ScopeEngine> {
    Ok(ScopeEngine::from_yaml(
        format!(
            "version: 1
snapshot:
  id: {id}
  program_id: lab
  source: manual_reviewed
  valid_from: 1
  expires_at: {expires_at}
  supersedes_id: {}
  rules:
    - {{ id: allow, effect: allow, kind: wildcard, target: '*.example.test', actions: [passive] }}
",
            previous.unwrap_or("null")
        )
        .as_bytes(),
    )?)
}

async fn setup(dir: &tempfile::TempDir) -> anyhow::Result<SqlitePool> {
    let pool = open_local(&dir.path().join("review.sqlite")).await?;
    let engine = revision("lab-1", None, 100_000)?;
    publish_reviewed_scope(&pool, &engine, || Ok(2)).await?;
    record_passive_run(
        &pool,
        &engine,
        PassiveRunInput {
            run_key: "seed",
            observed_at: 3,
            completeness: CollectionCompleteness::Partial,
            domains: &["www.example.test".to_owned()],
        },
        || Ok(4),
    )
    .await?;
    let asset: String = sqlx::query_scalar("SELECT asset_id FROM observations LIMIT 1")
        .fetch_one(&pool)
        .await?;
    sqlx::query(
        "INSERT INTO candidate_findings (id, program_id, asset_id, finding_type, state, created_at, triage_version)
         VALUES ('cand', 'lab', ?, 'new_asset', 'human_review_required', 5, 'none')",
    )
    .bind(asset)
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO reviews (id, program_id, candidate_id, reviewer_id, verdict, reviewed_at)
         VALUES ('rev', 'lab', 'cand', 'analyst-1', 'approve_for_validation', 6)",
    )
    .execute(&pool)
    .await?;
    Ok(pool)
}

fn reviewers() -> ReviewerAllowlist {
    ReviewerAllowlist::new([
        ("analyst-1".to_owned(), 1001),
        ("analyst-2".to_owned(), 1002),
    ])
}

async fn issue(pool: &SqlitePool, now: u64) -> anyhow::Result<ApprovalTicket> {
    Ok(issue_approval(
        pool,
        IssueApproval {
            program_id: "lab",
            review_id: "rev",
            operation_hash: OPERATION,
            ttl_seconds: 300,
        },
        || Ok(now),
    )
    .await?)
}

fn confirm(ticket: &ApprovalTicket) -> Confirmation<'_> {
    Confirmation {
        approval_id: &ticket.approval_id,
        nonce: &ticket.nonce,
        operation_hash: &ticket.operation_hash,
        scope_snapshot_id: &ticket.scope_snapshot_id,
        reviewer_id: "analyst-1",
        chat_id: 1001,
    }
}

async fn attempt(
    pool: &SqlitePool,
    confirmation: Confirmation<'_>,
    now: u64,
) -> anyhow::Result<Result<storage::ConsumedApproval, ConfirmationError>> {
    Ok(consume_approval(pool, confirmation, &reviewers(), || Ok(now)).await?)
}

#[tokio::test]
async fn a_valid_confirmation_consumes_once_and_replays_fail() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = setup(&dir).await?;
    let ticket = issue(&pool, 10).await?;
    assert_eq!(ticket.scope_snapshot_id, "lab-1");
    assert_eq!(ticket.expires_at, 310);
    assert_eq!(ticket.nonce.len(), 64);

    let consumed = attempt(&pool, confirm(&ticket), 20)
        .await?
        .expect("consumed");
    assert_eq!(consumed.review_id, "rev");
    assert_eq!(consumed.consumed_by, "analyst-1");
    assert_eq!(
        attempt(&pool, confirm(&ticket), 21).await?,
        Err(ConfirmationError::NotPending),
        "replay"
    );
    let mut other_reviewer = confirm(&ticket);
    other_reviewer.reviewer_id = "analyst-2";
    other_reviewer.chat_id = 1002;
    assert_eq!(
        attempt(&pool, other_reviewer, 22).await?,
        Err(ConfirmationError::NotPending)
    );
    let (state, by, chat): (String, String, i64) =
        sqlx::query_as("SELECT state, consumed_by, consumed_chat_id FROM approvals WHERE id = ?")
            .bind(&ticket.approval_id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(
        (state.as_str(), by.as_str(), chat),
        ("consumed", "analyst-1", 1001)
    );
    Ok(())
}

#[tokio::test]
async fn invalid_confirmations_fail_without_burning_the_approval() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = setup(&dir).await?;
    let ticket = issue(&pool, 10).await?;
    let other_hash = "f".repeat(64);
    let other_nonce = "0".repeat(64);

    let mut wrong_chat = confirm(&ticket);
    wrong_chat.chat_id = 1002;
    let mut outsider = confirm(&ticket);
    outsider.reviewer_id = "mallory";
    let mut wrong_hash = confirm(&ticket);
    wrong_hash.operation_hash = &other_hash;
    let mut wrong_nonce = confirm(&ticket);
    wrong_nonce.nonce = &other_nonce;
    let mut wrong_snapshot = confirm(&ticket);
    wrong_snapshot.scope_snapshot_id = "lab-0";
    let mut unknown = confirm(&ticket);
    unknown.approval_id = "missing";

    for (confirmation, error) in [
        (wrong_chat, ConfirmationError::WrongChat),
        (outsider, ConfirmationError::ReviewerNotAllowed),
        (wrong_hash, ConfirmationError::OperationMismatch),
        (wrong_nonce, ConfirmationError::NonceMismatch),
        (wrong_snapshot, ConfirmationError::StaleSnapshot),
        (unknown, ConfirmationError::UnknownApproval),
    ] {
        assert_eq!(
            attempt(&pool, confirmation, 20).await?,
            Err(error),
            "{error:?}"
        );
    }
    // Every failure is on record, and the approval still works for the right reviewer.
    let attempts: i64 = sqlx::query_scalar("SELECT count(*) FROM approval_attempts")
        .fetch_one(&pool)
        .await?;
    assert_eq!(attempts, 6);
    assert!(attempt(&pool, confirm(&ticket), 21).await?.is_ok());
    Ok(())
}

#[tokio::test]
async fn expired_approvals_fail_and_close() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = setup(&dir).await?;
    let ticket = issue(&pool, 10).await?;
    assert_eq!(
        attempt(&pool, confirm(&ticket), 310).await?,
        Err(ConfirmationError::Expired)
    );
    assert_eq!(
        attempt(&pool, confirm(&ticket), 311).await?,
        Err(ConfirmationError::NotPending)
    );
    let state: String = sqlx::query_scalar("SELECT state FROM approvals")
        .fetch_one(&pool)
        .await?;
    assert_eq!(state, "expired");
    Ok(())
}

#[tokio::test]
async fn a_newer_scope_revision_makes_the_approval_stale() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = setup(&dir).await?;
    let ticket = issue(&pool, 10).await?;
    publish_reviewed_scope(&pool, &revision("lab-2", Some("lab-1"), 100_000)?, || {
        Ok(15)
    })
    .await?;
    assert_eq!(
        attempt(&pool, confirm(&ticket), 20).await?,
        Err(ConfirmationError::StaleSnapshot)
    );
    // A fresh approval binds to the new head.
    let fresh = issue(&pool, 30).await?;
    assert_eq!(fresh.scope_snapshot_id, "lab-2");
    assert!(attempt(&pool, confirm(&fresh), 31).await?.is_ok());
    Ok(())
}

#[tokio::test]
async fn approvals_never_outlive_their_revision() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = setup(&dir).await?;
    publish_reviewed_scope(&pool, &revision("lab-2", Some("lab-1"), 100)?, || Ok(15)).await?;
    let ticket = issue(&pool, 50).await?;
    assert_eq!(ticket.expires_at, 100);
    assert!(matches!(
        issue_approval(
            &pool,
            IssueApproval {
                program_id: "lab",
                review_id: "rev",
                operation_hash: OPERATION,
                ttl_seconds: 60
            },
            || Ok(100)
        )
        .await,
        Err(StorageError::InactiveScope)
    ));
    for bad in [
        IssueApproval {
            program_id: "lab",
            review_id: "rev",
            operation_hash: "short",
            ttl_seconds: 60,
        },
        IssueApproval {
            program_id: "lab",
            review_id: "rev",
            operation_hash: OPERATION,
            ttl_seconds: 0,
        },
        IssueApproval {
            program_id: "lab",
            review_id: "rev",
            operation_hash: OPERATION,
            ttl_seconds: 3_601,
        },
        IssueApproval {
            program_id: "lab",
            review_id: "nope",
            operation_hash: OPERATION,
            ttl_seconds: 60,
        },
    ] {
        assert!(matches!(
            issue_approval(&pool, bad, || Ok(50)).await,
            Err(StorageError::InvalidApproval)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn concurrent_confirmations_consume_exactly_once() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = setup(&dir).await?;
    for round in 0..10u64 {
        let ticket = issue(&pool, 10 + round).await?;
        // Separate pools: separate SQLite connections racing on the same file.
        let a = open_local(&dir.path().join("review.sqlite")).await?;
        let b = open_local(&dir.path().join("review.sqlite")).await?;
        let reviewers = reviewers();
        let (left, right) = tokio::join!(
            consume_approval(&a, confirm(&ticket), &reviewers, || Ok(20 + round)),
            consume_approval(&b, confirm(&ticket), &reviewers, || Ok(20 + round))
        );
        let outcomes = [left?, right?];
        assert_eq!(
            outcomes.iter().filter(|o| o.is_ok()).count(),
            1,
            "round {round}"
        );
        assert!(outcomes.contains(&Err(ConfirmationError::NotPending)));
    }
    let consumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM approvals WHERE state = 'consumed'")
            .fetch_one(&pool)
            .await?;
    assert_eq!(consumed, 10);
    Ok(())
}

#[tokio::test]
async fn approval_history_cannot_be_rewritten() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = setup(&dir).await?;
    let ticket = issue(&pool, 10).await?;
    for statement in [
        "UPDATE approvals SET state = 'consumed', consumed_at = 20",
        "UPDATE approvals SET expires_at = 99999",
        "UPDATE approvals SET operation_hash = 'x', state = 'rejected'",
        "DELETE FROM approvals",
        "INSERT INTO approvals (id, program_id, review_id, scope_snapshot_id, operation_hash, nonce, issued_at, expires_at, state, consumed_at, consumed_by, consumed_chat_id)
         VALUES ('forged', 'lab', 'rev', 'lab-1', 'h', 'n2', 10, 20, 'consumed', 15, 'mallory', 1)",
    ] {
        assert!(sqlx::query(statement).execute(&pool).await.is_err(), "{statement}");
    }
    attempt(&pool, confirm(&ticket), 20)
        .await?
        .expect("still consumable");
    for statement in [
        "UPDATE approvals SET state = 'pending', consumed_at = NULL, consumed_by = NULL, consumed_chat_id = NULL",
        "UPDATE approval_attempts SET outcome = 'x'",
        "DELETE FROM approval_attempts",
    ] {
        assert!(sqlx::query(statement).execute(&pool).await.is_err(), "{statement}");
    }
    Ok(())
}

#[tokio::test]
async fn expiry_is_checked_again_right_before_consumption_commits() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = setup(&dir).await?;
    let ticket = issue(&pool, 10).await?;
    // The first reading is in time; by the second (just before commit) the approval expired,
    // as if another writer had held the lock past the deadline.
    let readings = std::cell::Cell::new(0);
    let clock = || {
        readings.set(readings.get() + 1);
        Ok(if readings.get() == 1 { 309 } else { 310 })
    };
    assert_eq!(
        consume_approval(&pool, confirm(&ticket), &reviewers(), clock).await?,
        Err(ConfirmationError::Expired)
    );
    let (state, consumed_at): (String, Option<i64>) =
        sqlx::query_as("SELECT state, consumed_at FROM approvals")
            .fetch_one(&pool)
            .await?;
    assert_eq!((state.as_str(), consumed_at), ("expired", None));
    let outcomes: Vec<String> =
        sqlx::query_scalar("SELECT outcome FROM approval_attempts ORDER BY attempted_at")
            .fetch_all(&pool)
            .await?;
    assert_eq!(outcomes, ["expired"]);
    Ok(())
}
