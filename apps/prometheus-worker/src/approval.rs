//! `approval` and `serve-review`: issue review approvals, announce them to the control plane and
//! apply signed confirmations (ADR 0009). The CLI and the HTTP route share one confirmation path.

use std::{env, net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{bail, ensure, Context, Result};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::post,
    Json, Router,
};
use clap::{Args, Subcommand};
use control_protocol::{
    valid_identifier, ApprovalPayload, ControlEvent, SignedEnvelope, MIN_KEY_BYTES,
};
use domain::{ApprovalId, ScopeSnapshotId};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use storage::{
    consume_approval, issue_approval, open_local, unix_time_seconds, Confirmation, IssueApproval,
    ReviewerAllowlist,
};

use crate::{
    control::{ControlIdentity, ControlSender},
    database::{self, emit},
    passive::read_bounded,
    relay::{self, EventRelay},
};

/// A confirmation older or newer than this is refused before touching the database.
const MAX_CONFIRMATION_SKEW_SECONDS: u64 = 120;
const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
const MAX_REVIEWERS_BYTES: usize = 64 * 1024;

#[derive(Args)]
pub struct ApprovalArgs {
    #[arg(long)]
    db: PathBuf,
    #[command(subcommand)]
    action: ApprovalAction,
}

#[derive(Subcommand)]
enum ApprovalAction {
    /// Issue a pending approval bound to the program's published scope revision.
    Issue {
        #[arg(long)]
        program: String,
        #[arg(long)]
        review: String,
        /// Hex BLAKE3 of the exact operation being approved.
        #[arg(long)]
        operation_hash: String,
        #[arg(long, default_value_t = 600)]
        ttl_seconds: u32,
        /// Announce the approval to this control plane, which asks the reviewer on Telegram.
        #[arg(long)]
        control_url: Option<String>,
    },
    /// Apply a signed `review_confirmed` envelope from the control plane.
    Confirm {
        #[arg(long)]
        envelope: PathBuf,
        /// YAML allowlist: `reviewers: [{ id: analyst-1, chat_id: 1001 }]`.
        #[arg(long)]
        reviewers: PathBuf,
    },
}

#[derive(Args)]
pub struct ServeReviewArgs {
    #[arg(long)]
    db: PathBuf,
    #[arg(long)]
    reviewers: PathBuf,
    /// Loopback only; publish through the restricted control proxy.
    #[arg(long, default_value = "127.0.0.1:8766")]
    listen: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewerFile {
    reviewers: Vec<ReviewerEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewerEntry {
    id: String,
    chat_id: i64,
}

fn load_reviewers(path: &std::path::Path) -> Result<ReviewerAllowlist> {
    let file: ReviewerFile = serde_yaml::from_slice(&read_bounded(path, MAX_REVIEWERS_BYTES)?)
        .context("invalid reviewer allowlist")?;
    ensure!(
        file.reviewers
            .iter()
            .all(|entry| valid_identifier(&entry.id)),
        "reviewer IDs must be simple identifiers"
    );
    Ok(ReviewerAllowlist::new(
        file.reviewers
            .into_iter()
            .map(|entry| (entry.id, entry.chat_id)),
    ))
}

/// The review channel uses its own key, separate from the worker's heartbeat key.
fn review_key() -> Result<(String, Vec<u8>)> {
    let key_id =
        env::var("PROMETHEUS_REVIEW_KEY_ID").context("missing PROMETHEUS_REVIEW_KEY_ID")?;
    let key = env::var("PROMETHEUS_REVIEW_KEY")
        .context("missing PROMETHEUS_REVIEW_KEY")?
        .into_bytes();
    ensure!(valid_identifier(&key_id), "invalid review key ID");
    ensure!(key.len() >= MIN_KEY_BYTES, "review key is too short");
    Ok((key_id, key))
}

struct ReviewApi {
    pool: SqlitePool,
    reviewers: ReviewerAllowlist,
    key_id: String,
    key: Vec<u8>,
}

fn refusal(status: StatusCode, reason: &str) -> (StatusCode, Value) {
    (status, json!({"consumed": false, "error": reason}))
}

/// Verify a confirmation envelope and consume the approval. Returns an HTTP status and body.
async fn apply(api: &ReviewApi, raw: &[u8]) -> Result<(StatusCode, Value)> {
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Ok(refusal(StatusCode::PAYLOAD_TOO_LARGE, "too_large"));
    }
    let Ok(envelope) = serde_json::from_slice::<SignedEnvelope>(raw) else {
        return Ok(refusal(StatusCode::BAD_REQUEST, "invalid_envelope"));
    };
    if envelope.key_id != api.key_id || envelope.verify(&api.key).is_err() {
        return Ok(refusal(StatusCode::UNAUTHORIZED, "invalid_signature"));
    }
    let ControlEvent::ReviewConfirmed(confirmation) = envelope.payload else {
        return Ok(refusal(StatusCode::FORBIDDEN, "wrong_event"));
    };
    if confirmation.issued_at.abs_diff(unix_time_seconds()?) > MAX_CONFIRMATION_SKEW_SECONDS {
        return Ok(refusal(StatusCode::CONFLICT, "outside_time_window"));
    }
    let result = consume_approval(
        &api.pool,
        Confirmation {
            approval_id: &confirmation.approval_id.0,
            nonce: &confirmation.nonce,
            operation_hash: &confirmation.operation_hash,
            scope_snapshot_id: &confirmation.scope_snapshot_id.0,
            reviewer_id: &confirmation.reviewer_id,
            chat_id: confirmation.chat_id,
        },
        &api.reviewers,
        unix_time_seconds,
    )
    .await
    .map_err(anyhow::Error::from);
    database::track_on(&api.pool, "approval-confirm", &result).await;
    let result = result?;
    Ok(match result {
        Ok(consumed) => (
            StatusCode::OK,
            json!({"consumed": true, "approval": consumed}),
        ),
        Err(error) => (
            StatusCode::CONFLICT,
            json!({"consumed": false, "error": error}),
        ),
    })
}

pub async fn run(args: ApprovalArgs) -> Result<()> {
    let pool = open_local(&args.db).await?;
    match args.action {
        ApprovalAction::Issue {
            program,
            review,
            operation_hash,
            ttl_seconds,
            control_url,
        } => {
            // Validate the control configuration before creating anything.
            let sender = control_url.as_deref().map(ControlSender::new).transpose()?;
            let ticket = issue_approval(
                &pool,
                IssueApproval {
                    program_id: &program,
                    review_id: &review,
                    operation_hash: &operation_hash,
                    ttl_seconds,
                },
                unix_time_seconds,
            )
            .await
            .map_err(anyhow::Error::from);
            database::track_on(&pool, "approval-issue", &ticket).await;
            let ticket = ticket?;
            if let Some(sender) = sender {
                sender
                    .review_requested(ApprovalPayload {
                        approval_id: ApprovalId(ticket.approval_id.clone()),
                        scope_snapshot_id: ScopeSnapshotId(ticket.scope_snapshot_id.clone()),
                        nonce: ticket.nonce.clone(),
                        operation_hash: ticket.operation_hash.clone(),
                        issued_at: ticket.issued_at,
                        ttl_seconds: u32::try_from(ticket.expires_at - ticket.issued_at)?,
                    })
                    .await?;
            }
            emit(serde_json::to_string(&ticket)?)?;
        }
        ApprovalAction::Confirm {
            envelope,
            reviewers,
        } => {
            let (key_id, key) = review_key()?;
            let api = ReviewApi {
                pool,
                reviewers: load_reviewers(&reviewers)?,
                key_id,
                key,
            };
            let (status, body) = apply(&api, &read_bounded(&envelope, MAX_ENVELOPE_BYTES)?).await?;
            emit(body)?;
            if status != StatusCode::OK {
                bail!("confirmation refused");
            }
        }
    }
    Ok(())
}

async fn confirm_route(
    State(api): State<Arc<ReviewApi>>,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    match apply(&api, &body).await {
        Ok((status, value)) => (status, Json(value)),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"consumed": false, "error": "unavailable"})),
        ),
    }
}

pub async fn serve(args: ServeReviewArgs) -> Result<()> {
    ensure!(
        args.listen.ip().is_loopback(),
        "the review API requires a loopback listener"
    );
    let (key_id, key) = review_key()?;
    let api = Arc::new(ReviewApi {
        pool: open_local(&args.db).await?,
        reviewers: load_reviewers(&args.reviewers)?,
        key_id,
        key,
    });
    let mut router = Router::new()
        .route("/v1/review/confirm", post(confirm_route))
        .with_state(api);
    // The control plane cannot accept connections on the phone, so it collects events here.
    if let Some(identity) = ControlIdentity::optional()? {
        router = router.merge(relay::router(EventRelay::new(identity)));
    }
    let router = router.layer(DefaultBodyLimit::max(MAX_ENVELOPE_BYTES));
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .context("could not bind the review listener")?;
    emit(json!({"listening": listener.local_addr()?.to_string()}))?;
    axum::serve(listener, router)
        .await
        .context("review listener failed")
}
