//! Candidate findings and their evidence (ADR 0012). Nothing here submits a report or reaches the
//! network: human steps only record an approval that the review flow already consumed.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use clap::{Args, Subcommand, ValueEnum};
use domain::TriageState;
use serde::Serialize;
use sqlx::SqlitePool;
use storage::{
    advance_candidate, attach_evidence, correlate_candidate, open_candidate, open_local,
    plan_transition, unix_time_seconds, CandidateInput, EvidenceInput, Reproducibility,
};

use crate::database::{emit, emit_committed};

#[derive(Args)]
pub struct FindingArgs {
    #[command(subcommand)]
    command: FindingCommand,
}

#[derive(Subcommand)]
enum FindingCommand {
    /// Open a candidate finding for an asset already in the inventory.
    Open {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        program: String,
        #[arg(long, default_value = "host")]
        asset_kind: String,
        #[arg(long)]
        asset: String,
        #[arg(long)]
        finding_type: String,
        #[arg(long)]
        triage_version: String,
    },
    /// Cite a stored observation as evidence. Its collector becomes the evidence source.
    Cite {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        candidate: String,
        #[arg(long)]
        observation: String,
        #[arg(long)]
        kind: String,
        /// `blake3:` and the hex digest of the redacted evidence content.
        #[arg(long)]
        blob: String,
        #[arg(long, value_enum)]
        reproducibility: CliReproducibility,
    },
    /// Show evidence by source, observations that could corroborate it, and the history.
    Show {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        candidate: String,
    },
    /// Record a step and the operation hash a reviewer approves. Approvals issued before the
    /// step was planned do not count.
    Plan {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        candidate: String,
        #[arg(long, value_enum)]
        to: Step,
    },
    /// Take a step. Human steps need the ID of an approval consumed for exactly that step.
    Advance {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        candidate: String,
        #[arg(long, value_enum)]
        to: Step,
        #[arg(long)]
        approval: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliReproducibility {
    Deterministic,
    Intermittent,
    Unreproduced,
}

impl From<CliReproducibility> for Reproducibility {
    fn from(value: CliReproducibility) -> Self {
        match value {
            CliReproducibility::Deterministic => Self::Deterministic,
            CliReproducibility::Intermittent => Self::Intermittent,
            CliReproducibility::Unreproduced => Self::Unreproduced,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Step {
    EvidenceComplete,
    HumanReviewRequired,
    ApprovedForValidation,
    HumanValidated,
    ReportReady,
    HumanApprovedForSubmission,
}

impl From<Step> for TriageState {
    fn from(step: Step) -> Self {
        match step {
            Step::EvidenceComplete => Self::EvidenceComplete,
            Step::HumanReviewRequired => Self::HumanReviewRequired,
            Step::ApprovedForValidation => Self::ApprovedForValidation,
            Step::HumanValidated => Self::HumanValidated,
            Step::ReportReady => Self::ReportReady,
            Step::HumanApprovedForSubmission => Self::HumanApprovedForSubmission,
        }
    }
}

async fn existing(db: &Path) -> Result<SqlitePool> {
    if !db.is_file() {
        bail!("database does not exist");
    }
    Ok(open_local(db).await?)
}

/// Output comes after the write committed, so a failure here must not count as a failed write.
fn print(value: &impl Serialize) -> Result<()> {
    emit_committed(serde_json::to_string(value)?)
}

impl FindingArgs {
    /// The database this command writes to. `show` only reads.
    pub fn written_database(&self) -> Option<&Path> {
        match &self.command {
            FindingCommand::Open { db, .. }
            | FindingCommand::Cite { db, .. }
            | FindingCommand::Plan { db, .. }
            | FindingCommand::Advance { db, .. } => Some(db),
            FindingCommand::Show { .. } => None,
        }
    }
}

pub async fn run(args: FindingArgs) -> Result<()> {
    match args.command {
        FindingCommand::Open {
            db,
            program,
            asset_kind,
            asset,
            finding_type,
            triage_version,
        } => {
            let pool = existing(&db).await?;
            let opened = open_candidate(
                &pool,
                CandidateInput {
                    program_id: &program,
                    asset_kind: &asset_kind,
                    asset_key: &asset,
                    finding_type: &finding_type,
                    triage_version: &triage_version,
                },
                unix_time_seconds,
            )
            .await?;
            print(&opened)
        }
        FindingCommand::Cite {
            db,
            candidate,
            observation,
            kind,
            blob,
            reproducibility,
        } => {
            let pool = existing(&db).await?;
            let cited = attach_evidence(
                &pool,
                EvidenceInput {
                    candidate_id: &candidate,
                    observation_id: &observation,
                    kind: &kind,
                    redacted_blob_ref: &blob,
                    reproducibility: reproducibility.into(),
                },
            )
            .await?;
            print(&cited)
        }
        FindingCommand::Show { db, candidate } => {
            let pool = existing(&db).await?;
            emit(serde_json::to_string(
                &correlate_candidate(&pool, &candidate).await?,
            )?)
        }
        FindingCommand::Plan { db, candidate, to } => {
            let pool = existing(&db).await?;
            print(&plan_transition(&pool, &candidate, to.into(), unix_time_seconds).await?)
        }
        FindingCommand::Advance {
            db,
            candidate,
            to,
            approval,
        } => {
            let pool = existing(&db).await?;
            let step = advance_candidate(
                &pool,
                &candidate,
                to.into(),
                approval.as_deref(),
                unix_time_seconds,
            )
            .await?;
            print(&step)
        }
    }
}
