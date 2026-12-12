//! `approval`: issue review approvals and apply signed confirmations (ADR 0009, M5a).

use std::{env, path::PathBuf};

use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Subcommand};
use control_protocol::{valid_identifier, ControlEvent, SignedEnvelope, MIN_KEY_BYTES};
use serde::Deserialize;
use storage::{
    consume_approval, issue_approval, open_local, unix_time_seconds, Confirmation, IssueApproval,
    ReviewerAllowlist,
};

use crate::passive::read_bounded;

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

pub async fn run(args: ApprovalArgs) -> Result<()> {
    let pool = open_local(&args.db).await?;
    let now = unix_time_seconds()?;
    match args.action {
        ApprovalAction::Issue {
            program,
            review,
            operation_hash,
            ttl_seconds,
        } => {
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
            .await?;
            println!("{}", serde_json::to_string(&ticket)?);
        }
        ApprovalAction::Confirm {
            envelope,
            reviewers,
        } => {
            let reviewers = load_reviewers(&reviewers)?;
            let (key_id, key) = review_key()?;
            let envelope: SignedEnvelope =
                serde_json::from_slice(&read_bounded(&envelope, MAX_ENVELOPE_BYTES)?)
                    .context("invalid confirmation envelope")?;
            ensure!(
                envelope.key_id == key_id,
                "confirmation signed with an unknown key"
            );
            envelope
                .verify(&key)
                .context("confirmation signature is invalid")?;
            let ControlEvent::ReviewConfirmed(confirmation) = envelope.payload else {
                bail!("envelope is not a review confirmation");
            };
            ensure!(
                confirmation.issued_at.abs_diff(now) <= MAX_CONFIRMATION_SKEW_SECONDS,
                "confirmation is outside the accepted time window"
            );
            let result = consume_approval(
                &pool,
                Confirmation {
                    approval_id: &confirmation.approval_id.0,
                    nonce: &confirmation.nonce,
                    operation_hash: &confirmation.operation_hash,
                    scope_snapshot_id: &confirmation.scope_snapshot_id.0,
                    reviewer_id: &confirmation.reviewer_id,
                    chat_id: confirmation.chat_id,
                },
                &reviewers,
                unix_time_seconds,
            )
            .await?;
            match result {
                Ok(consumed) => println!(
                    "{}",
                    serde_json::json!({"consumed": true, "approval": consumed})
                ),
                Err(error) => {
                    println!("{}", serde_json::json!({"consumed": false, "error": error}));
                    bail!("confirmation refused");
                }
            }
        }
    }
    Ok(())
}
