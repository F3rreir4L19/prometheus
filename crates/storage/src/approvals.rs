//! Human review approvals in the data plane (ADR 0009, M5a, issue #12). The PENDING -> CONSUMED
//! transition is atomic and checked against the approval, the reviewer allowlist and the scope
//! revision that is published now. A failed attempt is recorded and never burns the approval.

use std::collections::BTreeMap;

use serde::Serialize;
use sqlx::SqlitePool;

use crate::{publication::load_published_head, stable_id, StorageError};

pub const MAX_APPROVAL_TTL_SECONDS: u32 = 3_600;

#[derive(Clone, Debug)]
pub struct IssueApproval<'a> {
    pub program_id: &'a str,
    pub review_id: &'a str,
    /// Hex BLAKE3 of the exact operation the reviewer is asked to approve.
    pub operation_hash: &'a str,
    pub ttl_seconds: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ApprovalTicket {
    pub approval_id: String,
    pub scope_snapshot_id: String,
    pub nonce: String,
    pub operation_hash: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

/// Who may confirm: each reviewer is bound to one chat.
#[derive(Clone, Debug, Default)]
pub struct ReviewerAllowlist(BTreeMap<String, i64>);

impl ReviewerAllowlist {
    pub fn new(entries: impl IntoIterator<Item = (String, i64)>) -> Self {
        Self(entries.into_iter().collect())
    }

    fn chat_of(&self, reviewer: &str) -> Option<i64> {
        self.0.get(reviewer).copied()
    }
}

#[derive(Clone, Debug)]
pub struct Confirmation<'a> {
    pub approval_id: &'a str,
    pub nonce: &'a str,
    pub operation_hash: &'a str,
    pub scope_snapshot_id: &'a str,
    pub reviewer_id: &'a str,
    pub chat_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmationError {
    UnknownApproval,
    /// Already consumed, expired or rejected: covers replays.
    NotPending,
    Expired,
    ReviewerNotAllowed,
    WrongChat,
    NonceMismatch,
    OperationMismatch,
    /// The approval's revision is no longer the published, valid head of the program.
    StaleSnapshot,
}

impl ConfirmationError {
    fn label(self) -> &'static str {
        match self {
            Self::UnknownApproval => "unknown_approval",
            Self::NotPending => "not_pending",
            Self::Expired => "expired",
            Self::ReviewerNotAllowed => "reviewer_not_allowed",
            Self::WrongChat => "wrong_chat",
            Self::NonceMismatch => "nonce_mismatch",
            Self::OperationMismatch => "operation_mismatch",
            Self::StaleSnapshot => "stale_snapshot",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ConsumedApproval {
    pub approval_id: String,
    pub review_id: String,
    pub scope_snapshot_id: String,
    pub operation_hash: String,
    pub consumed_by: String,
    pub consumed_at: u64,
}

fn hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Issue a pending approval bound to the program's published head. The clock is read under the
/// write lock.
pub async fn issue_approval(
    pool: &SqlitePool,
    request: IssueApproval<'_>,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<ApprovalTicket, StorageError> {
    if !hex64(request.operation_hash)
        || request.ttl_seconds == 0
        || request.ttl_seconds > MAX_APPROVAL_TTL_SECONDS
    {
        return Err(StorageError::InvalidApproval);
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = clock()?;
    let head = load_published_head(&mut tx, request.program_id)
        .await?
        .ok_or(StorageError::InactiveScope)?;
    let (valid_from, expires): (i64, i64) =
        sqlx::query_as("SELECT valid_from, expires_at FROM scope_snapshots WHERE id = ?")
            .bind(&head.id)
            .fetch_one(&mut *tx)
            .await?;
    let now_sql = i64::try_from(now)?;
    if !(valid_from..expires).contains(&now_sql) {
        return Err(StorageError::InactiveScope);
    }
    let review: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM reviews WHERE id = ? AND program_id = ?")
            .bind(request.review_id)
            .bind(request.program_id)
            .fetch_optional(&mut *tx)
            .await?;
    if review.is_none() {
        return Err(StorageError::InvalidApproval);
    }
    // An approval never outlives the revision it is bound to.
    let expires_at = (now_sql + i64::from(request.ttl_seconds)).min(expires);
    let nonce: String = sqlx::query_scalar("SELECT lower(hex(randomblob(32)))")
        .fetch_one(&mut *tx)
        .await?;
    let approval_id = stable_id("approval", &[request.program_id, request.review_id, &nonce]);
    sqlx::query(
        "INSERT INTO approvals (id, program_id, review_id, scope_snapshot_id, operation_hash, nonce,
             issued_at, expires_at, state)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending')",
    )
    .bind(&approval_id)
    .bind(request.program_id)
    .bind(request.review_id)
    .bind(&head.id)
    .bind(request.operation_hash)
    .bind(&nonce)
    .bind(now_sql)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ApprovalTicket {
        approval_id,
        scope_snapshot_id: head.id,
        nonce,
        operation_hash: request.operation_hash.to_owned(),
        issued_at: now,
        expires_at: u64::try_from(expires_at)?,
    })
}

#[derive(sqlx::FromRow)]
struct PendingApproval {
    program_id: String,
    review_id: String,
    scope_snapshot_id: String,
    operation_hash: String,
    nonce: String,
    expires_at: i64,
    state: String,
}

/// Consume an approval exactly once. Every attempt, accepted or not, is recorded. The clock is
/// read after the write lock is held and again right before the consumption commits.
pub async fn consume_approval(
    pool: &SqlitePool,
    confirmation: Confirmation<'_>,
    reviewers: &ReviewerAllowlist,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<Result<ConsumedApproval, ConfirmationError>, StorageError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = clock()?;
    let now_sql = i64::try_from(now)?;
    let approval: Option<PendingApproval> = sqlx::query_as(
        "SELECT program_id, review_id, scope_snapshot_id, operation_hash, nonce, expires_at, state
         FROM approvals WHERE id = ?",
    )
    .bind(confirmation.approval_id)
    .fetch_optional(&mut *tx)
    .await?;

    let verdict = match &approval {
        None => Err(ConfirmationError::UnknownApproval),
        Some(approval) => check(&mut tx, approval, &confirmation, reviewers, now_sql).await?,
    };

    if let (Some(approval), Err(ConfirmationError::Expired)) = (&approval, verdict) {
        // Expiry is a fact of time, not of the caller: close the approval.
        if approval.state == "pending" {
            sqlx::query(
                "UPDATE approvals SET state = 'expired' WHERE id = ? AND state = 'pending'",
            )
            .bind(confirmation.approval_id)
            .execute(&mut *tx)
            .await?;
        }
    }
    let consumed = match (&approval, verdict) {
        (Some(approval), Ok(())) => {
            let updated = sqlx::query(
                "UPDATE approvals SET state = 'consumed', consumed_at = ?, consumed_by = ?,
                     consumed_chat_id = ?
                 WHERE id = ? AND state = 'pending'",
            )
            .bind(now_sql)
            .bind(confirmation.reviewer_id)
            .bind(confirmation.chat_id)
            .bind(confirmation.approval_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if updated == 1 {
                Ok(ConsumedApproval {
                    approval_id: confirmation.approval_id.to_owned(),
                    review_id: approval.review_id.clone(),
                    scope_snapshot_id: approval.scope_snapshot_id.clone(),
                    operation_hash: approval.operation_hash.clone(),
                    consumed_by: confirmation.reviewer_id.to_owned(),
                    consumed_at: now,
                })
            } else {
                Err(ConfirmationError::NotPending)
            }
        }
        (_, Err(error)) => Err(error),
        (None, Ok(())) => Err(ConfirmationError::UnknownApproval),
    };
    if let (Some(approval), Ok(_)) = (&approval, &consumed) {
        // The approval must still be valid at the moment the consumption commits.
        let late = clock()?;
        if i64::try_from(late)? >= approval.expires_at {
            tx.rollback().await?;
            return expire_late(pool, &confirmation, late).await;
        }
    }
    let outcome = match &consumed {
        Ok(_) => "consumed",
        Err(error) => error.label(),
    };
    sqlx::query(
        "INSERT INTO approval_attempts (id, approval_id, attempted_at, outcome, reviewer_id, chat_id)
         VALUES ('attempt-' || lower(hex(randomblob(16))), ?, ?, ?, ?, ?)",
    )
    .bind(confirmation.approval_id)
    .bind(now_sql)
    .bind(outcome)
    .bind(confirmation.reviewer_id)
    .bind(confirmation.chat_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(consumed)
}

/// The clock passed the expiry while the confirmation was being checked: close and record.
async fn expire_late(
    pool: &SqlitePool,
    confirmation: &Confirmation<'_>,
    late: u64,
) -> Result<Result<ConsumedApproval, ConfirmationError>, StorageError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("UPDATE approvals SET state = 'expired' WHERE id = ? AND state = 'pending'")
        .bind(confirmation.approval_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO approval_attempts (id, approval_id, attempted_at, outcome, reviewer_id, chat_id)
         VALUES ('attempt-' || lower(hex(randomblob(16))), ?, ?, 'expired', ?, ?)",
    )
    .bind(confirmation.approval_id)
    .bind(i64::try_from(late)?)
    .bind(confirmation.reviewer_id)
    .bind(confirmation.chat_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Err(ConfirmationError::Expired))
}

async fn check(
    tx: &mut sqlx::SqliteConnection,
    approval: &PendingApproval,
    confirmation: &Confirmation<'_>,
    reviewers: &ReviewerAllowlist,
    now: i64,
) -> Result<Result<(), ConfirmationError>, StorageError> {
    if approval.state != "pending" {
        return Ok(Err(ConfirmationError::NotPending));
    }
    // Who is asking comes first: an outsider learns nothing about the approval's contents.
    let Some(chat) = reviewers.chat_of(confirmation.reviewer_id) else {
        return Ok(Err(ConfirmationError::ReviewerNotAllowed));
    };
    if chat != confirmation.chat_id {
        return Ok(Err(ConfirmationError::WrongChat));
    }
    if now >= approval.expires_at {
        return Ok(Err(ConfirmationError::Expired));
    }
    if approval.nonce != confirmation.nonce {
        return Ok(Err(ConfirmationError::NonceMismatch));
    }
    if approval.operation_hash != confirmation.operation_hash {
        return Ok(Err(ConfirmationError::OperationMismatch));
    }
    let head = load_published_head(tx, &approval.program_id).await?;
    let head_valid: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM scope_snapshots WHERE id = ? AND valid_from <= ? AND ? < expires_at",
    )
    .bind(&approval.scope_snapshot_id)
    .bind(now)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    if confirmation.scope_snapshot_id != approval.scope_snapshot_id
        || head.map(|head| head.id).as_deref() != Some(approval.scope_snapshot_id.as_str())
        || head_valid.is_none()
    {
        return Ok(Err(ConfirmationError::StaleSnapshot));
    }
    Ok(Ok(()))
}
